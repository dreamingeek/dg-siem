using System.Collections.Concurrent;
using System.Text.Json;
using DreaminGeek.Siem.Core;
using DreaminGeek.Siem.Data;
using DreaminGeek.Siem.Data.Entities;
using DreaminGeek.Siem.Ingest;
using DreaminGeek.Siem.Parsers.Vendors;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace DreaminGeek.Siem.Web.Microsoft365;

/// <summary>
/// Collects each connected Microsoft 365 organization's audit log every few minutes: starts the Management Activity
/// API subscriptions it needs, lists the content blobs that became available since the last pass (per content type,
/// at most 24 hours per request, never more than 7 days back), downloads them and hands the records to the ingest
/// pipeline as the tenant's events. Where it got to is saved per content type, so a restart carries on from there.
/// </summary>
public sealed partial class Microsoft365Collector(
    IDbContextFactory<SiemDbContext> dbFactory,
    IHttpClientFactory httpFactory,
    IDataProtectionProvider protection,
    IngestPipeline pipeline,
    IOptions<Microsoft365Options> options,
    ILogger<Microsoft365Collector> logger) : BackgroundService
{
    public const string HttpClientName = "microsoft365";

    /// <summary>The API keeps content for 7 days; start a little inside that.</summary>
    internal static readonly TimeSpan MaxLookback = TimeSpan.FromDays(7) - TimeSpan.FromMinutes(30);

    /// <summary>Re-list this much before the cursor, in case a blob is listed late; blobs already read are skipped.</summary>
    internal static readonly TimeSpan Overlap = TimeSpan.FromMinutes(15);

    private static readonly TimeSpan MaxWindow = TimeSpan.FromHours(24);

    private readonly IDataProtector _protector = protection.CreateProtector(ProtectorPurpose);
    internal const string ProtectorPurpose = "DreaminGeek.Siem.Microsoft365.v1";

    private readonly SemaphoreSlim _wake = new(0);
    private readonly ConcurrentDictionary<Guid, SemaphoreSlim> _locks = new();
    private readonly ConcurrentDictionary<Guid, byte> _requested = new();
    /// <summary>Blobs read recently, per connection: content ID → when it became available.</summary>
    private readonly ConcurrentDictionary<Guid, ConcurrentDictionary<string, DateTimeOffset>> _seen = new();

    public string Protect(string secret) => _protector.Protect(secret);

    internal string Unprotect(string stored) => _protector.Unprotect(stored);

    /// <summary>Collect a connection on the next pass, without waiting for its schedule.</summary>
    public void Request(Guid connectionId)
    {
        _requested[connectionId] = 0;
        _wake.Release();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LogPassFailed(logger, ex.Message);
            }
            try
            {
                await _wake.WaitAsync(TimeSpan.FromMinutes(1), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    internal async Task RunOnceAsync(CancellationToken ct)
    {
        List<Guid> due;
        var now = DateTimeOffset.UtcNow;
        var every = TimeSpan.FromMinutes(Math.Max(1, options.Value.PollMinutes));
        await using (var db = await dbFactory.CreateDbContextAsync(ct))
        {
            var connections = await db.Microsoft365Connections.AsNoTracking().Where(c => c.Enabled)
                .Select(c => new { c.Id, c.LastPollAt }).ToListAsync(ct);
            due = connections.Where(c => _requested.ContainsKey(c.Id) || c.LastPollAt is null || now - c.LastPollAt >= every).Select(c => c.Id).ToList();
        }
        foreach (var id in due)
        {
            _requested.TryRemove(id, out _);
            await CollectAsync(id, ct);
        }
    }

    /// <summary>One pass over one connection. Errors are saved on the connection rather than thrown.</summary>
    public async Task CollectAsync(Guid connectionId, CancellationToken ct)
    {
        var gate = _locks.GetOrAdd(connectionId, _ => new SemaphoreSlim(1, 1));
        if (!await gate.WaitAsync(0, ct))
        {
            return; // Already running.
        }
        try
        {
            await using var db = await dbFactory.CreateDbContextAsync(ct);
            var c = await db.Microsoft365Connections.Include(x => x.Tenant).SingleOrDefaultAsync(x => x.Id == connectionId, ct);
            if (c is null)
            {
                return;
            }
            var before = c.EventsCollected;
            try
            {
                await PollAsync(db, c, ct);
                c.LastSuccessAt = DateTimeOffset.UtcNow;
                c.LastError = null;
                LogCollected(logger, c.Tenant.Slug, c.Name ?? c.DirectoryId, c.EventsCollected - before);
            }
            catch (Exception ex) when (ex is Microsoft365Exception or HttpRequestException or TaskCanceledException { InnerException: TimeoutException }
                or System.Security.Cryptography.CryptographicException or InvalidOperationException)
            {
                c.LastError = ex switch
                {
                    System.Security.Cryptography.CryptographicException => "The saved client secret can't be decrypted (the server's data protection keys changed). Enter it again.",
                    HttpRequestException or TaskCanceledException => "Couldn't reach Microsoft: " + ex.Message,
                    _ => ex.Message,
                };
                if (c.LastError.Length > 2000)
                {
                    c.LastError = c.LastError[..2000];
                }
                LogFailed(logger, c.Tenant.Slug, c.Name ?? c.DirectoryId, c.LastError);
            }
            c.LastPollAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(CancellationToken.None);
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>Signs in and lists the subscriptions, without collecting: for <b>Test</b> on the page.</summary>
    public async Task<Dictionary<string, bool>> TestAsync(string cloud, string directoryId, string clientId, string secret, CancellationToken ct)
    {
        var api = new ManagementApi(httpFactory.CreateClient(HttpClientName), cloud, directoryId, clientId, secret, options.Value);
        return await api.SubscriptionsAsync(ct);
    }

    private async Task PollAsync(SiemDbContext db, Microsoft365Connection c, CancellationToken ct)
    {
        var api = new ManagementApi(httpFactory.CreateClient(HttpClientName), c.Cloud, c.DirectoryId, c.ClientId, Unprotect(c.ClientSecret), options.Value);
        var subscriptions = await api.SubscriptionsAsync(ct);
        var problems = new List<string>();
        foreach (var type in c.ContentTypes)
        {
            if (!subscriptions.TryGetValue(type, out var enabled) || !enabled)
            {
                try
                {
                    await api.StartSubscriptionAsync(type, ct);
                    LogStarted(logger, c.Tenant.Slug, type);
                }
                catch (Microsoft365Exception ex)
                {
                    problems.Add($"{type}: {ex.Message}");
                }
            }
        }

        var cursors = ReadCursors(c.Cursors);
        var seen = _seen.GetOrAdd(c.Id, _ => new ConcurrentDictionary<string, DateTimeOffset>(StringComparer.Ordinal));
        var input = Microsoft365Parser.Input + ":" + (string.IsNullOrWhiteSpace(c.Name) ? c.DirectoryId : c.Name.Trim());
        foreach (var type in c.ContentTypes)
        {
            try
            {
                var now = DateTimeOffset.UtcNow;
                var cursor = cursors.TryGetValue(type, out var saved) ? saved : now - MaxLookback;
                foreach (var (start, end) in Windows(cursor, now, seen.IsEmpty ? TimeSpan.Zero : Overlap))
                {
                    var blobs = await api.ContentAsync(type, start, end, ct);
                    foreach (var blob in blobs.OrderBy(b => b.Created))
                    {
                        if (seen.ContainsKey(blob.ContentId))
                        {
                            continue;
                        }
                        var records = await api.RecordsAsync(blob.ContentUri, ct);
                        await EnqueueAsync(c.Tenant.Slug, input, records, ct);
                        seen[blob.ContentId] = blob.Created;
                        c.EventsCollected += records.Count;
                    }
                    cursors[type] = end;
                    c.Cursors = JsonSerializer.Serialize(cursors);
                    await db.SaveChangesAsync(CancellationToken.None);
                }
            }
            catch (Microsoft365Exception ex)
            {
                problems.Add(ex.Message);
            }
        }
        // Forget blobs that are well behind every cursor.
        var keepAfter = DateTimeOffset.UtcNow - Overlap - TimeSpan.FromHours(1);
        foreach (var (id, created) in seen)
        {
            if (created < keepAfter)
            {
                seen.TryRemove(id, out _);
            }
        }
        if (problems.Count > 0)
        {
            throw new Microsoft365Exception(string.Join(" ", problems.Distinct()));
        }
    }

    private async Task EnqueueAsync(string slug, string input, List<string> records, CancellationToken ct)
    {
        if (records.Count == 0)
        {
            return;
        }
        // Don't pile onto a struggling event store: wait, and give up this pass (the cursor stays put) after 2 minutes.
        for (var i = 0; !pipeline.Accepting; i++)
        {
            if (i >= 24)
            {
                throw new InvalidOperationException("The event store isn't accepting events; collection resumes from here next time.");
            }
            await Task.Delay(TimeSpan.FromSeconds(5), ct);
        }
        var now = DateTimeOffset.UtcNow;
        await pipeline.EnqueueAsync(slug, records.Select(r => new RawEnvelope(now, input, null, r)), ct);
    }

    /// <summary>
    /// The [start, end) windows to list, from the cursor (less any overlap, never more than 7 days back) up to now,
    /// each at most 24 hours long.
    /// </summary>
    internal static IEnumerable<(DateTimeOffset Start, DateTimeOffset End)> Windows(DateTimeOffset cursor, DateTimeOffset now, TimeSpan overlap)
    {
        var start = cursor - overlap;
        if (start < now - MaxLookback)
        {
            start = now - MaxLookback;
        }
        // The API takes whole seconds.
        start = new DateTimeOffset(start.UtcTicks - start.UtcTicks % TimeSpan.TicksPerSecond, TimeSpan.Zero);
        var last = new DateTimeOffset(now.UtcTicks - now.UtcTicks % TimeSpan.TicksPerSecond, TimeSpan.Zero);
        while (start < last)
        {
            var end = start + MaxWindow < last ? start + MaxWindow : last;
            yield return (start, end);
            start = end;
        }
    }

    internal static Dictionary<string, DateTimeOffset> ReadCursors(string? json)
    {
        if (string.IsNullOrEmpty(json))
        {
            return new(StringComparer.Ordinal);
        }
        try
        {
            return JsonSerializer.Deserialize<Dictionary<string, DateTimeOffset>>(json) is { } d
                ? new Dictionary<string, DateTimeOffset>(d, StringComparer.Ordinal)
                : new(StringComparer.Ordinal);
        }
        catch (JsonException)
        {
            return new(StringComparer.Ordinal);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Microsoft 365 {Tenant}/{Organization}: {Count} records")]
    private static partial void LogCollected(ILogger logger, string tenant, string organization, long count);

    [LoggerMessage(Level = LogLevel.Information, Message = "Microsoft 365 {Tenant}: started the {ContentType} subscription")]
    private static partial void LogStarted(ILogger logger, string tenant, string contentType);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Microsoft 365 {Tenant}/{Organization}: {Reason}")]
    private static partial void LogFailed(ILogger logger, string tenant, string organization, string reason);

    [LoggerMessage(Level = LogLevel.Error, Message = "Microsoft 365 collection pass failed: {Reason}")]
    private static partial void LogPassFailed(ILogger logger, string reason);
}
