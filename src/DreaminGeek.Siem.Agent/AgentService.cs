using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DreaminGeek.Siem.Agent.Buffering;
using DreaminGeek.Siem.Agent.Inputs;
using DreaminGeek.Siem.Agent.Server;
using DreaminGeek.Siem.Core.Agents;
using Microsoft.Extensions.Options;

namespace DreaminGeek.Siem.Agent;

/// <summary>
/// Runs the agent: enroll if needed, then the disk-buffer writer, the shipper, the inputs from the
/// server-side config (restarted when it changes), and certificate renewal.
/// </summary>
public sealed partial class AgentService(IOptions<AgentOptions> options, ILoggerFactory loggers, IHostApplicationLifetime lifetime) : BackgroundService
{
    private readonly ILogger _logger = loggers.CreateLogger<AgentService>();

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var o = options.Value;
        var store = new AgentStore(o.DataDirectory);

        if (!store.IsEnrolled)
        {
            if (o.ServerUrl is null || string.IsNullOrWhiteSpace(o.EnrollmentToken))
            {
                LogNotEnrolled(_logger, o.DataDirectory);
                lifetime.StopApplication();
                return;
            }
            try
            {
                var name = string.IsNullOrWhiteSpace(o.Name) ? Environment.MachineName.ToLowerInvariant() : o.Name;
                var enrolled = await Enroller.EnrollAsync(store, o.ServerUrl, o.EnrollmentToken, name, stoppingToken);
                LogEnrolled(_logger, name, enrolled.TenantSlug);
            }
            catch (AgentEnrollmentException ex)
            {
                LogEnrollFailed(_logger, ex.Message);
                lifetime.StopApplication();
                return;
            }
        }

        using var server = new ServerClient(store);
        using var buffer = new DiskBuffer(store.BufferDirectory, o.MaxBufferBytes, o.MaxEventsPerSegment, o.SegmentMaxAge);
        var shipper = new Shipper(buffer, server, loggers.CreateLogger<Shipper>());
        var (url, tenant, _) = store.LoadState();
        LogStarting(_logger, ServerClient.Version, url, tenant);

        var loops = new Dictionary<Task, string>
        {
            [buffer.RunWriterAsync(stoppingToken)] = "buffer writer",
            [shipper.RunAsync(stoppingToken)] = "shipper",
            [RunInputsAsync(store, server, buffer, stoppingToken)] = "inputs and config",
            [RenewLoopAsync(store, server, o.RenewBeforeDays, stoppingToken)] = "certificate renewal",
            [StatsLoopAsync(buffer, stoppingToken)] = "statistics",
            [new AgentUpdater(store, server, loggers.CreateLogger<AgentUpdater>()).RunAsync(stoppingToken)] = "updates",
        };

        // Each loop runs until shutdown. If one ends any other way, the agent is no longer doing its job (that's how an
        // agent could sit there running but sending nothing): exit with an error so systemd or the Windows service
        // manager starts it again, rather than carry on half-working.
        var ended = await Task.WhenAny(loops.Keys);
        if (stoppingToken.IsCancellationRequested)
        {
            await Task.WhenAll(loops.Keys).ContinueWith(_ => { }, TaskScheduler.Default);
            return;
        }
        var cause = ended.Exception?.GetBaseException();
        LogLoopEnded(_logger, cause, loops[ended], cause?.Message ?? "it returned");
        Environment.ExitCode = 1;
        lifetime.StopApplication();
    }

    /// <summary>Runs <paramref name="step"/> until shutdown; any other error is logged and the step retried after a pause.</summary>
    private async Task KeepRunningAsync(string what, TimeSpan pause, Func<Task> step, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await step();
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                LogLoopError(_logger, ex, what, ex.Message, pause);
                await Task.Delay(pause, ct);
            }
        }
    }

    /// <summary>Starts inputs from the cached config, then polls the server and restarts them on change.</summary>
    private Task RunInputsAsync(AgentStore store, ServerClient server, DiskBuffer buffer, CancellationToken ct) =>
        KeepRunningAsync("inputs and config", TimeSpan.FromSeconds(30), () => RunInputsOnceAsync(store, server, buffer, ct), ct);

    private async Task RunInputsOnceAsync(AgentStore store, ServerClient server, DiskBuffer buffer, CancellationToken ct)
    {
        AgentConfig config;
        try
        {
            config = store.LoadConfig() ?? new AgentConfig();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            LogConfigUnreadable(_logger, ex.Message); // the first poll fetches it again
            config = new AgentConfig();
        }
        var applied = Serialize(config);
        while (!ct.IsCancellationRequested)
        {
            using var inputsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var inputs = StartInputs(config, buffer, server.ClientCertificate, store, inputsCts.Token);
            try
            {
                (config, applied) = await PollUntilChangedAsync(store, server, buffer, config, applied, ct);
            }
            finally
            {
                // Also when polling fails, so a restart of this loop doesn't find the ports still taken.
                await inputsCts.CancelAsync();
                await Task.WhenAll(inputs.Select(t => t.ContinueWith(_ => { }, TaskScheduler.Default)));
            }
        }
    }

    /// <summary>Polls the server until the config changes; returns the new one.</summary>
    private async Task<(AgentConfig Config, string Applied)> PollUntilChangedAsync(AgentStore store, ServerClient server, DiskBuffer buffer,
        AgentConfig config, string applied, CancellationToken ct)
    {
        while (true)
        {
            await Task.Delay(TimeSpan.FromSeconds(Math.Clamp(config.ConfigPollSeconds, 10, 3600)), ct);
            AgentConfig? fresh;
            try
            {
                fresh = await server.GetConfigAsync(Status(buffer), ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                // Timeouts, a garbled answer, anything: keep the current inputs and ask again next time.
                LogConfigPollFailed(_logger, ex is TaskCanceledException ? "no answer in time" : ex.Message);
                continue;
            }
            if (fresh is not null && Serialize(fresh) != applied)
            {
                LogConfigChanged(_logger);
                try
                {
                    store.SaveConfig(fresh);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    LogConfigSaveFailed(_logger, ex.Message); // run it anyway; the old one is used after a restart
                }
                return (fresh, Serialize(fresh));
            }
        }
    }

    private List<Task> StartInputs(AgentConfig config, DiskBuffer buffer, X509Certificate2 certificate, AgentStore store, CancellationToken ct)
    {
        var hints = new SourceHints(config.SourceHints);
        var positions = new FilePositions(store.FilePositionsPath);
        var bookmarks = new EventLogBookmarks(store.EventLogBookmarksPath);
        var tasks = new List<Task>();
        foreach (var input in config.Inputs)
        {
            var logger = loggers.CreateLogger($"DreaminGeek.Siem.Agent.Inputs.{input.Type}");
            Func<Task> run = input.Type switch
            {
                InputType.SyslogUdp => () => new SyslogUdpInput(input, hints, buffer, logger).RunAsync(ct),
                InputType.SyslogTcp => () => new SyslogTcpInput(input, hints, buffer, null, logger).RunAsync(ct),
                InputType.SyslogTls => () => new SyslogTcpInput(input, hints, buffer, certificate, logger).RunAsync(ct),
                InputType.File => () => new FileTailInput(input, buffer, positions, logger).RunAsync(ct),
                InputType.Hec => () => new HecInput(input, buffer, certificate, logger).RunAsync(ct),
                InputType.InfluxDb => () => new InfluxHttpInput(input, buffer, certificate, logger).RunAsync(ct),
                InputType.InfluxDbUdp => () => new InfluxUdpInput(input, buffer, logger).RunAsync(ct),
                InputType.Otlp => () => new OtlpInput(input, buffer, certificate, logger, grpc: false).RunAsync(ct),
                InputType.OtlpGrpc => () => new OtlpInput(input, buffer, certificate, logger, grpc: true).RunAsync(ct),
                InputType.Prometheus => async () =>
                {
                    using var scraper = new PrometheusInput(input, buffer, logger);
                    await scraper.RunAsync(ct);
                },
                InputType.WindowsEventLog => () =>
                {
                    if (OperatingSystem.IsWindows())
                    {
                        return new WindowsEventLogInput(input, buffer, bookmarks, logger).RunAsync(ct);
                    }
                    LogWindowsOnly(_logger);
                    return Task.CompletedTask;
                },
                _ => () => Task.CompletedTask,
            };
            tasks.Add(Supervise(input, run, ct));
        }
        return tasks;
    }

    /// <summary>Keeps one input running; if it fails, it's started again after 30s.</summary>
    private async Task Supervise(InputConfig input, Func<Task> run, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await run();
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                // A bind failure (port in use, no permission) or anything else: one input stopping must not stay stopped.
                LogInputFailed(_logger, input.Type, input.Port, ex.Message);
                await Task.Delay(TimeSpan.FromSeconds(30), ct).ContinueWith(_ => { }, TaskScheduler.Default);
            }
        }
    }

    private Task RenewLoopAsync(AgentStore store, ServerClient server, int renewBeforeDays, CancellationToken ct) =>
        KeepRunningAsync("certificate renewal", TimeSpan.FromMinutes(15), () => RenewAsync(store, server, renewBeforeDays, ct), ct);

    private async Task RenewAsync(AgentStore store, ServerClient server, int renewBeforeDays, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            if (server.ClientCertificate.NotAfter.ToUniversalTime() < DateTime.UtcNow.AddDays(renewBeforeDays))
            {
                try
                {
                    var (_, tenant, _) = store.LoadState();
                    var (keyPem, csrPem) = KeyMaterial.NewKeyAndCsr(server.ClientCertificate.GetNameInfo(X509NameType.SimpleName, false));
                    var certPem = await server.RenewAsync(csrPem, ct);
                    store.SaveRenewal(certPem, keyPem);
                    server.Reload();
                    LogRenewed(_logger, tenant, server.ClientCertificate.NotAfter);
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException
                                               or System.Security.Cryptography.CryptographicException or IOException)
                {
                    if (ct.IsCancellationRequested)
                    {
                        throw;
                    }
                    LogRenewFailed(_logger, ex is TaskCanceledException ? "no answer in time" : ex.Message);
                    // Try again soon while the certificate still works; every 6 hours was too slow near the end.
                    await Task.Delay(TimeSpan.FromMinutes(15), ct);
                    continue;
                }
            }
            await Task.Delay(TimeSpan.FromHours(6), ct);
        }
    }

    private Task StatsLoopAsync(DiskBuffer buffer, CancellationToken ct) =>
        KeepRunningAsync("statistics", TimeSpan.FromMinutes(1), () => StatsAsync(buffer, ct), ct);

    private async Task StatsAsync(DiskBuffer buffer, CancellationToken ct)
    {
        long dropped = 0, evicted = 0;
        string? writeError = null;
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromMinutes(1), ct);
            if (buffer.LastWriteError is { } error && error != writeError)
            {
                LogBufferWriteFailed(_logger, error);
            }
            writeError = buffer.LastWriteError;
            if (buffer.Dropped != dropped || buffer.Evicted != evicted)
            {
                LogDataLoss(_logger, buffer.Dropped - dropped, buffer.Evicted - evicted);
                dropped = buffer.Dropped;
                evicted = buffer.Evicted;
            }
        }
    }

    private static AgentStatusReport? Status(DiskBuffer buffer)
    {
        try
        {
            return buffer.Status();
        }
        catch (IOException)
        {
            return null; // best effort: the config poll matters more
        }
    }

    private static string Serialize(AgentConfig config) => JsonSerializer.Serialize(config, AgentJsonContext.Default.AgentConfig);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The config has a WindowsEventLog input, which only runs on Windows agents; ignoring it")]
    private static partial void LogWindowsOnly(ILogger logger);

    [LoggerMessage(Level = LogLevel.Critical, Message = "Agent is not enrolled. Run 'dg-siem-agent enroll --server <url> --token <token> --name <name>' or set Agent:ServerUrl and Agent:EnrollmentToken. Data directory: {DataDirectory}")]
    private static partial void LogNotEnrolled(ILogger logger, string dataDirectory);

    [LoggerMessage(Level = LogLevel.Information, Message = "Enrolled as {Name} for tenant {Tenant}")]
    private static partial void LogEnrolled(ILogger logger, string name, string tenant);

    [LoggerMessage(Level = LogLevel.Critical, Message = "Enrollment failed: {Reason}")]
    private static partial void LogEnrollFailed(ILogger logger, string reason);

    [LoggerMessage(Level = LogLevel.Information, Message = "dg-siem-agent {Version} starting; server {Server}, tenant {Tenant}")]
    private static partial void LogStarting(ILogger logger, string version, Uri server, string tenant);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not fetch config from server ({Error}); keeping current inputs")]
    private static partial void LogConfigPollFailed(ILogger logger, string error);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Couldn't read the saved config ({Error}); waiting for the server's")]
    private static partial void LogConfigUnreadable(ILogger logger, string error);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Couldn't save the new config ({Error}); running it anyway")]
    private static partial void LogConfigSaveFailed(ILogger logger, string error);

    [LoggerMessage(Level = LogLevel.Error, Message = "Agent {What} failed: {Error}. Retrying in {Pause}")]
    private static partial void LogLoopError(ILogger logger, Exception exception, string what, string error, TimeSpan pause);

    [LoggerMessage(Level = LogLevel.Critical, Message = "Agent {What} stopped ({Reason}); exiting so the service manager restarts the agent")]
    private static partial void LogLoopEnded(ILogger logger, Exception? exception, string what, string reason);

    [LoggerMessage(Level = LogLevel.Information, Message = "Config changed on the server; restarting inputs")]
    private static partial void LogConfigChanged(ILogger logger);

    [LoggerMessage(Level = LogLevel.Error, Message = "Input {Type} on port {Port} failed: {Error}. Retrying in 30s")]
    private static partial void LogInputFailed(ILogger logger, InputType type, int port, string error);

    [LoggerMessage(Level = LogLevel.Information, Message = "Renewed agent certificate for tenant {Tenant}; valid until {NotAfter}")]
    private static partial void LogRenewed(ILogger logger, string tenant, DateTime notAfter);

    [LoggerMessage(Level = LogLevel.Error, Message = "Certificate renewal failed: {Error}. Will retry")]
    private static partial void LogRenewFailed(ILogger logger, string error);

    [LoggerMessage(Level = LogLevel.Error, Message = "Can't write to the disk buffer: {Error}. Events are dropped until it can")]
    private static partial void LogBufferWriteFailed(ILogger logger, string error);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Data loss in the last minute: {Dropped} events dropped (writer overloaded), {Evicted} evicted (buffer full)")]
    private static partial void LogDataLoss(ILogger logger, long dropped, long evicted);
}
