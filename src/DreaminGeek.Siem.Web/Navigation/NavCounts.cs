using DreaminGeek.Siem.Data;
using DreaminGeek.Siem.Data.Entities;
using DreaminGeek.Siem.Web.Cases;
using DreaminGeek.Siem.Web.Health;
using DreaminGeek.Siem.Web.Microsoft365;
using Microsoft.EntityFrameworkCore;

namespace DreaminGeek.Siem.Web.Navigation;

/// <summary>What the menu flags for global admins: things that need attention, counted.</summary>
/// <param name="HealthProblems">Health checks that are failing (not warnings).</param>
/// <param name="CasesDue">Open cases whose notice deadline is within <see cref="NavCounts.CaseWarning"/> or past, with no notice sent.</param>
/// <param name="Microsoft365Problems">Collecting connections with an error, or a client secret within 30 days of expiring.</param>
public sealed record NavCountsSnapshot(int HealthProblems, int CasesDue, int Microsoft365Problems)
{
    public static NavCountsSnapshot None { get; } = new(0, 0, 0);
}

/// <summary>
/// The counts behind the menu's badges. Recounted in the background at most once a minute, so drawing the menu never
/// waits on the health checks: a page gets the last counts, and a stale one starts a recount for the next page.
/// </summary>
public sealed partial class NavCounts(IDbContextFactory<SiemDbContext> dbFactory, HealthService health, ILogger<NavCounts> logger)
{
    /// <summary>Flag a case this long before its notice is due.</summary>
    public static readonly TimeSpan CaseWarning = TimeSpan.FromDays(7);

    private static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(1);

    private readonly Lock _gate = new();
    private NavCountsSnapshot _last = NavCountsSnapshot.None;
    private DateTimeOffset _counted = DateTimeOffset.MinValue;
    private Task? _running;

    /// <summary>The latest counts; starts a recount if they're more than a minute old.</summary>
    public NavCountsSnapshot Current
    {
        get
        {
            lock (_gate)
            {
                if (DateTimeOffset.UtcNow - _counted > MaxAge && _running is null)
                {
                    _running = Task.Run(RecountAsync, CancellationToken.None);
                }
                return _last;
            }
        }
    }

    /// <summary>Recount now (e.g. right after a case changes) and return the result.</summary>
    public async Task<NavCountsSnapshot> RecountAsync()
    {
        try
        {
            var counts = await CountAsync(CancellationToken.None);
            lock (_gate)
            {
                _last = counts;
                _counted = DateTimeOffset.UtcNow;
            }
            return counts;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogFailed(logger, ex.Message);
            lock (_gate)
            {
                _counted = DateTimeOffset.UtcNow; // Don't retry on every page.
            }
            return _last;
        }
        finally
        {
            lock (_gate)
            {
                _running = null;
            }
        }
    }

    private async Task<NavCountsSnapshot> CountAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        List<string> tenants;
        int casesDue, m365;
        await using (var db = await dbFactory.CreateDbContextAsync(ct))
        {
            tenants = await db.Tenants.Select(t => t.Slug).ToListAsync(ct);
            var awareBy = now - CaseService.NoticeWindow + CaseWarning;
            casesDue = await db.Cases.CountAsync(c => c.Status != CaseStatus.Closed && c.NoticeRequired != CaseAnswer.No && c.NoticeSentAt == null
                && c.AwareAt <= awareBy, ct);
            var secretBy = DateOnly.FromDateTime(now.UtcDateTime.Add(Microsoft365Service.SecretWarning));
            m365 = await db.Microsoft365Connections.CountAsync(c => c.Enabled && (c.LastError != null || c.SecretExpires <= secretBy), ct);
        }
        var report = await health.GetAsync(tenants, ct);
        return new NavCountsSnapshot(report.Checks.Count(c => c.Level == CheckLevel.Bad), casesDue, m365);
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Couldn't count the menu's badges: {Reason}")]
    private static partial void LogFailed(ILogger logger, string reason);
}
