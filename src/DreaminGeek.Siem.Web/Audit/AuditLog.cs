using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using DreaminGeek.Siem.Data;
using DreaminGeek.Siem.Data.Entities;
using DreaminGeek.Siem.Web.Security;
using Microsoft.EntityFrameworkCore;

namespace DreaminGeek.Siem.Web.Audit;

/// <summary>Action names in the audit log, so the viewer's filter and the docs use the same words.</summary>
public static class AuditActions
{
    public const string SignIn = "sign-in";
    public const string SignInFailed = "sign-in-failed";
    public const string SignOut = "sign-out";
    public const string Search = "search";
    public const string EventView = "event.view";
    public const string DashboardView = "dashboard.view";
    public const string ExportSearch = "export.search";
    public const string ExportAlerts = "export.alerts";
    public const string ExportAudit = "export.audit";
}

/// <summary>
/// The access audit log: who signed in, searched, viewed, exported or changed what. <see cref="Record"/> never blocks
/// or throws; entries go to a single background writer, which chains each one to the previous by hash and saves them
/// to PostgreSQL. Entries are never updated or deleted by the app.
/// </summary>
public sealed partial class AuditLog(IDbContextFactory<SiemDbContext> dbFactory, IHttpContextAccessor http, ILogger<AuditLog> logger)
    : BackgroundService
{
    private sealed record Pending(DateTimeOffset At, Guid? UserId, string? Actor, string Action, IReadOnlyList<string> Tenants,
        string? Target, string? Detail, string? ClientIp);

    private readonly Channel<Pending> _queue = Channel.CreateBounded<Pending>(new BoundedChannelOptions(50_000)
    {
        SingleReader = true,
        FullMode = BoundedChannelFullMode.Wait,
    });

    private readonly ConcurrentDictionary<Guid, string> _emails = new();

    /// <summary>Records something a signed-in user (or the CLI) did. <paramref name="caller"/> null means the server itself.</summary>
    public void Record(UserAccess? caller, string action, IEnumerable<string>? tenants = null, string? target = null, string? detail = null) =>
        Record(caller is { IsShell: false } ? caller.UserId : null, caller is null ? "system" : caller.IsShell ? "cli" : null,
            action, tenants, target, detail);

    /// <param name="userId">The user, when known; their email is looked up.</param>
    /// <param name="actor">Who it was when there's no user (the email tried at a failed sign-in, "cli", "system").</param>
    public void Record(Guid? userId, string? actor, string action, IEnumerable<string>? tenants = null, string? target = null,
        string? detail = null, string? clientIp = null)
    {
        var entry = new Pending(Now(), userId == Guid.Empty ? null : userId, actor, action,
            tenants?.Where(t => !string.IsNullOrEmpty(t)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList() ?? [],
            Clip(target, 2000), Clip(detail, 4000), Clip(clientIp ?? ClientIp(http.HttpContext), 128));
        if (!_queue.Writer.TryWrite(entry))
        {
            // Only when 50,000 entries are already waiting (the database has been unreachable for a long time).
            LogDropped(logger, action);
        }
    }

    /// <summary>Saves everything queued now. For the admin CLI, where the background writer doesn't run.</summary>
    public async Task FlushAsync()
    {
        var batch = new List<Pending>();
        while (_queue.Reader.TryRead(out var item))
        {
            batch.Add(item);
        }
        if (batch.Count > 0)
        {
            await SaveAsync(batch, null);
        }
    }

    /// <summary>The address the request came from: the first X-Forwarded-For hop when a proxy added one, else the peer.</summary>
    public static string? ClientIp(HttpContext? context)
    {
        if (context is null)
        {
            return null;
        }
        var peer = context.Connection.RemoteIpAddress?.ToString();
        var forwarded = context.Request.Headers["X-Forwarded-For"].ToString();
        if (string.IsNullOrWhiteSpace(forwarded))
        {
            return peer;
        }
        var first = forwarded.Split(',')[0].Trim();
        return first.Length == 0 || first == peer ? peer : $"{first} (via {peer})";
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        string? previous = null;
        while (await WaitAsync(stoppingToken))
        {
            var batch = new List<Pending>();
            while (batch.Count < 500 && _queue.Reader.TryRead(out var item))
            {
                batch.Add(item);
            }
            // Keep trying (with the same batch) until it's saved: losing entries quietly would defeat the point.
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    previous = await SaveAsync(batch, previous);
                    break;
                }
                catch (Exception ex) when (ex is DbUpdateException or Npgsql.NpgsqlException or InvalidOperationException or TimeoutException)
                {
                    previous = null; // re-read the chain's end next time
                    LogSaveFailed(logger, ex, batch.Count);
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(Math.Min(60, 2 << Math.Min(attempt, 5))), stoppingToken);
                    }
                    catch (OperationCanceledException)
                    {
                        // Shutting down: one last try below, then give up.
                        try
                        {
                            await SaveAsync(batch, null);
                        }
                        catch (Exception last) when (last is DbUpdateException or Npgsql.NpgsqlException or InvalidOperationException or TimeoutException)
                        {
                            LogSaveFailed(logger, last, batch.Count);
                        }
                        return;
                    }
                }
            }
        }
    }

    private async Task<bool> WaitAsync(CancellationToken ct)
    {
        try
        {
            return await _queue.Reader.WaitToReadAsync(ct);
        }
        catch (OperationCanceledException)
        {
            // Shutting down: write what's queued, then stop.
            return _queue.Reader.TryPeek(out _);
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        _queue.Writer.TryComplete();
        await base.StopAsync(cancellationToken);
    }

    /// <returns>The hash of the last entry saved.</returns>
    private async Task<string> SaveAsync(IReadOnlyList<Pending> batch, string? previous)
    {
        await using var db = await dbFactory.CreateDbContextAsync(CancellationToken.None);
        previous ??= await db.AuditEntries.OrderByDescending(a => a.Id).Select(a => a.Hash).FirstOrDefaultAsync() ?? string.Empty;
        var missing = batch.Where(p => p.UserId is { } id && !_emails.ContainsKey(id)).Select(p => p.UserId!.Value).Distinct().ToList();
        if (missing.Count > 0)
        {
            foreach (var u in await db.Users.Where(u => missing.Contains(u.Id)).Select(u => new { u.Id, u.Email }).ToListAsync())
            {
                _emails[u.Id] = u.Email ?? u.Id.ToString();
            }
        }

        var hash = previous;
        foreach (var p in batch)
        {
            var entry = new AuditEntry
            {
                At = p.At,
                UserId = p.UserId,
                Actor = Clip(p.Actor ?? (p.UserId is { } id ? _emails.GetValueOrDefault(id, id.ToString()) : "unknown"), 256)!,
                Action = Clip(p.Action, 64)!,
                Tenants = [.. p.Tenants],
                Target = p.Target,
                Detail = p.Detail,
                ClientIp = p.ClientIp,
                Hash = string.Empty,
            };
            entry.Hash = hash = ComputeHash(hash, entry);
            db.AuditEntries.Add(entry);
        }
        await db.SaveChangesAsync();
        return hash;
    }

    /// <summary>The chain hash: SHA-256 over the previous hash and every field, one per line.</summary>
    public static string ComputeHash(string previous, AuditEntry e)
    {
        ArgumentNullException.ThrowIfNull(e);
        var text = string.Join('\n', previous, e.At.UtcDateTime.ToString("O", CultureInfo.InvariantCulture), e.UserId?.ToString() ?? string.Empty,
            e.Actor, e.Action, string.Join(',', e.Tenants), e.Target ?? string.Empty, e.Detail ?? string.Empty, e.ClientIp ?? string.Empty);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>Now, to the microsecond PostgreSQL stores, so the hash still matches after a round trip.</summary>
    private static DateTimeOffset Now()
    {
        var ticks = DateTimeOffset.UtcNow.UtcTicks;
        return new DateTimeOffset(ticks - (ticks % 10), TimeSpan.Zero);
    }

    private static string? Clip(string? value, int max) => value is { Length: > 0 } v && v.Length > max ? v[..(max - 1)] + "…" : value;

    [LoggerMessage(Level = LogLevel.Error, Message = "Audit log queue is full; dropped a {Action} entry")]
    private static partial void LogDropped(ILogger logger, string action);

    [LoggerMessage(Level = LogLevel.Error, Message = "Couldn't save {Count} audit log entries; retrying")]
    private static partial void LogSaveFailed(ILogger logger, Exception exception, int count);
}
