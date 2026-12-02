using DreaminGeek.Siem.Agent.Server;

namespace DreaminGeek.Siem.Agent.Buffering;

/// <summary>Sends sealed segments oldest-first, deleting each once the server accepts it.</summary>
public sealed partial class Shipper(DiskBuffer buffer, ServerClient server, ILogger<Shipper> logger)
{
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromSeconds(60);

    /// <summary>Rebuild the connection to the server when nothing has gone through for this long.</summary>
    private static readonly TimeSpan ReconnectAfter = TimeSpan.FromMinutes(5);

    /// <summary>When a batch last reached the server (or the shipper started): the agent's watchdog reads this.</summary>
    public DateTime LastProgressUtc { get; private set; } = DateTime.UtcNow;

    /// <summary>Ships until the agent stops. Nothing but shutdown ends it: any other error is logged and retried.</summary>
    public async Task RunAsync(CancellationToken ct)
    {
        var backoff = TimeSpan.FromSeconds(1);
        var lastReconnect = DateTime.UtcNow;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                backoff = await ShipNextAsync(backoff, ct);
                // Retrying for a while with no luck: start again with fresh connections, in case the old ones are
                // stuck (a NAT or firewall that dropped them silently, a server address that moved).
                var stuck = DateTime.UtcNow - LastProgressUtc;
                if (stuck > ReconnectAfter && DateTime.UtcNow - lastReconnect > ReconnectAfter)
                {
                    LogReconnecting(logger, stuck);
                    server.Reload();
                    lastReconnect = DateTime.UtcNow;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                LogUnexpected(logger, ex, backoff);
                await Task.Delay(backoff, ct);
                backoff = Next(backoff);
            }
        }
    }

    /// <returns>The backoff for the next attempt.</returns>
    private async Task<TimeSpan> ShipNextAsync(TimeSpan backoff, CancellationToken ct)
    {
        var segments = buffer.SealedSegments();
        if (segments.Count == 0)
        {
            await buffer.WaitForSegmentAsync(TimeSpan.FromSeconds(2), ct);
            LastProgressUtc = DateTime.UtcNow; // nothing to send isn't being stuck
            return backoff;
        }

        var segment = segments[0];
        byte[] body;
        int count;
        try
        {
            body = ServerClient.Gzip(DiskBuffer.BuildBatchJson(segment, out count));
        }
        catch (FileNotFoundException)
        {
            return backoff; // evicted by the size cap meanwhile
        }

        if (count == 0)
        {
            DiskBuffer.Complete(segment);
            return backoff;
        }

        var (result, status) = await server.ShipAsync(body, ct);
        switch (result)
        {
            case ShipResult.Accepted:
                DiskBuffer.Complete(segment);
                LastProgressUtc = DateTime.UtcNow;
                LogShipped(logger, count, segments.Count - 1);
                return TimeSpan.FromSeconds(1);
            case ShipResult.Rejected:
                buffer.Reject(segment);
                LastProgressUtc = DateTime.UtcNow; // the server answered
                LogRejected(logger, count, (int?)status, Path.GetFileName(segment));
                return backoff;
            case ShipResult.Unauthorized:
                LogUnauthorized(logger, (int?)status, backoff);
                await Task.Delay(backoff, ct);
                return Next(backoff);
            default:
                if (logger.IsEnabled(LogLevel.Warning))
                {
                    LogRetry(logger, status is null ? "no response" : $"HTTP {(int)status}", segments.Count, backoff);
                }
                await Task.Delay(backoff, ct);
                return Next(backoff);
        }
    }

    private static TimeSpan Next(TimeSpan current) => current * 2 > MaxBackoff ? MaxBackoff : current * 2;

    [LoggerMessage(Level = LogLevel.Warning, Message = "Nothing has reached the server for {Stuck}; reconnecting")]
    private static partial void LogReconnecting(ILogger logger, TimeSpan stuck);

    [LoggerMessage(Level = LogLevel.Error, Message = "Unexpected error sending to the server; data is kept, retrying in {Backoff}")]
    private static partial void LogUnexpected(ILogger logger, Exception exception, TimeSpan backoff);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Shipped {Count} events; {Pending} segments pending")]
    private static partial void LogShipped(ILogger logger, int count, int pending);

    [LoggerMessage(Level = LogLevel.Error, Message = "Server rejected a batch of {Count} events (HTTP {Status}); moved {Segment} to buffer/rejected")]
    private static partial void LogRejected(ILogger logger, int count, int? status, string segment);

    [LoggerMessage(Level = LogLevel.Error, Message = "Server refused this agent (HTTP {Status}). Revoked or replaced? Data is kept; retrying in {Backoff}")]
    private static partial void LogUnauthorized(ILogger logger, int? status, TimeSpan backoff);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Server unavailable ({Status}); {Pending} segments buffered, retrying in {Backoff}")]
    private static partial void LogRetry(ILogger logger, string status, int pending, TimeSpan backoff);
}
