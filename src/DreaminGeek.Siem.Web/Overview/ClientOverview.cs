using System.Globalization;
using DreaminGeek.Siem.Data;
using DreaminGeek.Siem.Data.Entities;
using DreaminGeek.Siem.Storage.ClickHouse;
using DreaminGeek.Siem.Web.Agents;
using DreaminGeek.Siem.Web.Cases;
using DreaminGeek.Siem.Web.Health;
using DreaminGeek.Siem.Web.Microsoft365;
using DreaminGeek.Siem.Web.Navigation;
using DreaminGeek.Siem.Web.Search;
using DreaminGeek.Siem.Web.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;

namespace DreaminGeek.Siem.Web.Overview;

public enum ClientLevel
{
    Ok = 0,
    Warn = 1,
    Bad = 2,
}

/// <summary>Something that needs looking at, with where to fix it.</summary>
public sealed record AttentionItem(ClientLevel Level, string Text, string Link, string? Tenant = null);

/// <summary>A client's last 24 hours: failed sign-ins, people who signed in, blocked connections, sign-in countries not seen in the 30 days before.</summary>
public sealed record ClientDay(long FailedSignIns, long PeopleSignedIn, long Blocked, IReadOnlyList<string> NewCountries);

/// <summary>Something a client is probably missing.</summary>
public sealed record CoverageGap(string Text, string Link);

/// <param name="SourcesActive">Sources with events in the last 24 hours (of the sources seen in the last 8 days).</param>
/// <param name="Microsoft365">Null without a connection; otherwise "ok", the error, or the secret's expiry.</param>
public sealed record ClientRow(
    string Slug, string Name, ClientLevel Level, int Alerts24h, int AlertsHigh24h, int OpenCases, int CasesDue, int SourcesActive, int SourcesTotal,
    IReadOnlyList<string> QuietSources, int AgentsOnline, int AgentsTotal, IReadOnlyList<string> AgentsDown, (ClientLevel Level, string Text)? Microsoft365,
    DateTimeOffset? LastEvent, ClientDay? Day, IReadOnlyList<CoverageGap> Gaps);

public sealed record ClientBoard(DateTimeOffset At, IReadOnlyList<AttentionItem> Attention, IReadOnlyList<ClientRow> Clients, string? Error);

/// <summary>
/// The Overview's MSP view for global admins: one row per client (alerts, cases, sources, agents, Microsoft 365, last
/// event), what needs attention across all of them, each client's last 24 hours, and what each is missing.
/// </summary>
public sealed class ClientOverview(
    IDbContextFactory<SiemDbContext> dbFactory,
    HealthService health,
    SearchService search,
    TenantAccess access,
    Microsoft.Extensions.Caching.Memory.IMemoryCache cache)
{
    /// <summary>The board is reused this long, so reloading the Overview doesn't rerun every search.</summary>
    public static readonly TimeSpan CacheFor = TimeSpan.FromMinutes(2);

    // These searches run over every client's events, so they filter on columns ClickHouse stores on their own
    // (dataset, action, outcome, user) and avoid the fields map, which costs a full read of every event they touch.

    /// <summary>
    /// Sign-ins by people: Windows logons (interactive, remote and network, e.g. file shares), Entra ID and authentik.
    /// Machine accounts (<c>…$</c>) and Windows' built-in service accounts aren't counted.
    /// </summary>
    internal const string PeopleSignIns =
        "outcome=success ((dataset=windows.security action=logged-in) OR (dataset IN (m365.entra, authentik.event) action IN (UserLoggedIn, login))) " +
        "NOT user=*$ NOT user IN (SYSTEM, \"LOCAL SERVICE\", \"NETWORK SERVICE\", \"ANONYMOUS LOGON\") NOT user=DWM-* NOT user=UMFD-*";

    /// <summary>
    /// Sign-ins that carry a country: Entra ID and authentik. Windows logons come from the client's own network, so
    /// they're left out; that also keeps the 30-day lookback off the largest dataset.
    /// </summary>
    internal const string CountrySignIns = "outcome=success dataset IN (m365.entra, authentik.event) action IN (UserLoggedIn, login) country=*";

    internal const string FailedSignIns = "event.category=authentication outcome=failure";

    internal const string Blocked = "action IN (blocked, block, drop, deny, denied, reject)";

    public async Task<ClientBoard> BuildAsync(UserAccess? caller, IReadOnlyCollection<string> tenants, CancellationToken ct, bool fresh = false)
    {
        ArgumentNullException.ThrowIfNull(tenants);
        await access.RequireGlobalAdminAsync(caller, "Only global admins see the client board.", ct);
        var key = "client-board:" + string.Join(',', tenants.Order(StringComparer.Ordinal));
        if (!fresh && cache.TryGetValue(key, out ClientBoard? cached) && cached is not null)
        {
            return cached;
        }
        var board = await BuildFreshAsync(tenants, ct);
        cache.Set(key, board, CacheFor);
        return board;
    }

    private async Task<ClientBoard> BuildFreshAsync(IReadOnlyCollection<string> tenants, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        string? error = null;

        // The health report brings sources, agents and the server-wide checks in one go.
        var reportTask = health.GetAsync(tenants, ct);
        var dayTask = DaysAsync(tenants, now, ct);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var names = await db.Tenants.AsNoTracking().Where(t => tenants.Contains(t.Slug)).ToDictionaryAsync(t => t.Slug, t => t.Name, ct);
        var since = now.AddHours(-24);
        var firings = await db.AlertFirings.AsNoTracking().Where(f => f.FiredAt >= since && tenants.Contains(f.TenantSlug))
            .GroupBy(f => f.TenantSlug)
            .Select(g => new { Tenant = g.Key, All = g.Count(), High = g.Count(f => f.Severity >= AlertSeverity.High) })
            .ToDictionaryAsync(x => x.Tenant, ct);
        var cases = await db.Cases.AsNoTracking().Where(c => c.Status != CaseStatus.Closed && tenants.Contains(c.Tenant.Slug))
            .Select(c => new { Tenant = c.Tenant.Slug, c.Number, c.Title, c.AwareAt, c.NoticeRequired, c.NoticeSentAt }).ToListAsync(ct);
        var m365 = await db.Microsoft365Connections.AsNoTracking().Where(c => tenants.Contains(c.Tenant.Slug))
            .Select(c => new { Tenant = c.Tenant.Slug, c.Name, c.DirectoryId, c.Enabled, c.LastError, c.SecretExpires, c.LastSuccessAt }).ToListAsync(ct);
        var packs = await db.TenantPacks.AsNoTracking().Where(p => tenants.Contains(p.Tenant.Slug)).Select(p => new { Tenant = p.Tenant.Slug, p.PackId }).ToListAsync(ct);
        var rules = await db.AlertRules.AsNoTracking().Where(r => r.Enabled).Select(r => new { Tenant = r.Tenant == null ? null : r.Tenant.Slug, r.PackId }).ToListAsync(ct);

        HealthReport? report = null;
        try
        {
            report = await reportTask;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            error = "Couldn't read sources and agents: " + ex.Message;
        }
        var days = await dayTask;
        error ??= days.Error;

        var ignored = report?.Settings ?? DreaminGeek.Siem.Alerting.HealthSettings.Default;
        var sources = (report?.Sources ?? []).Where(s => !ignored.IsIgnored(s.Key)).ToList();
        var agents = (report?.Agents ?? []).Where(a => a.State != AgentState.Revoked).ToList();
        var dueBy = now + NavCounts.CaseWarning;

        var rows = new List<ClientRow>();
        var attention = new List<AttentionItem>();
        foreach (var slug in tenants.OrderBy(t => t, StringComparer.Ordinal))
        {
            var level = ClientLevel.Ok;
            void Raise(ClientLevel l) => level = l > level ? l : level;

            var mine = sources.Where(s => s.Tenant == slug).ToList();
            var quiet = mine.Where(s => s.State == SourceState.Quiet).Select(s => $"{s.Host} ({s.Dataset})").ToList();
            foreach (var q in quiet)
            {
                attention.Add(new(ClientLevel.Bad, $"{slug}: {q} has gone quiet", $"admin/health?tenant={Uri.EscapeDataString(slug)}#sources", slug));
            }
            if (quiet.Count > 0)
            {
                Raise(ClientLevel.Bad);
            }

            var myAgents = agents.Where(a => a.Tenant == slug).ToList();
            var down = myAgents.Where(a => a.State == AgentState.Offline).Select(a => a.Name).ToList();
            foreach (var a in myAgents.Where(a => a.State != AgentState.Online))
            {
                attention.Add(new(a.State == AgentState.Offline ? ClientLevel.Bad : ClientLevel.Warn,
                    $"{slug}: agent {a.Name} {(a.State == AgentState.Offline ? "is offline" : "is checking in late")} (last seen {AgentHealth.Ago(a.LastSeen)})",
                    "admin/agents", slug));
                Raise(a.State == AgentState.Offline ? ClientLevel.Bad : ClientLevel.Warn);
            }

            var f = firings.GetValueOrDefault(slug);
            if (f is { High: > 0 })
            {
                attention.Add(new(ClientLevel.Warn, $"{slug}: {f.High} high or critical alert{(f.High == 1 ? "" : "s")} in the last 24 hours",
                    "alerts/history", slug));
                Raise(ClientLevel.Warn);
            }

            var myCases = cases.Where(c => c.Tenant == slug).ToList();
            var due = 0;
            foreach (var c in myCases.Where(c => c.NoticeRequired != CaseAnswer.No && c.NoticeSentAt is null))
            {
                var deadline = c.AwareAt + CaseService.NoticeWindow;
                if (deadline <= dueBy)
                {
                    due++;
                    var overdue = deadline < now;
                    attention.Add(new(overdue ? ClientLevel.Bad : ClientLevel.Warn,
                        $"{slug}: case {c.Number} notice {(overdue ? "overdue since" : "due by")} {deadline.UtcDateTime:yyyy-MM-dd} ({c.Title})", $"cases/{c.Number}", slug));
                    Raise(overdue ? ClientLevel.Bad : ClientLevel.Warn);
                }
            }

            (ClientLevel, string)? m365Status = null;
            var myM365 = m365.Where(c => c.Tenant == slug && c.Enabled).ToList();
            if (myM365.Count > 0)
            {
                m365Status = (ClientLevel.Ok, "ok");
                foreach (var c in myM365)
                {
                    var name = c.Name ?? c.DirectoryId;
                    if (c.LastError is not null)
                    {
                        m365Status = (ClientLevel.Bad, "error");
                        attention.Add(new(ClientLevel.Bad, $"{slug}: Microsoft 365 ({name}): {c.LastError}", "admin/microsoft365", slug));
                        Raise(ClientLevel.Bad);
                    }
                    else if (c.SecretExpires is { } exp && exp.DayNumber - DateOnly.FromDateTime(now.UtcDateTime).DayNumber is var d
                             && d <= Microsoft365Service.SecretWarning.TotalDays)
                    {
                        if (m365Status.Value.Item1 < ClientLevel.Bad)
                        {
                            m365Status = (d < 0 ? ClientLevel.Bad : ClientLevel.Warn, d < 0 ? "secret expired" : $"secret {d}d");
                        }
                        attention.Add(new(d < 0 ? ClientLevel.Bad : ClientLevel.Warn,
                            $"{slug}: Microsoft 365 ({name}) client secret {(d < 0 ? "expired" : "expires")} {exp:yyyy-MM-dd}", "admin/microsoft365", slug));
                        Raise(d < 0 ? ClientLevel.Bad : ClientLevel.Warn);
                    }
                }
            }

            var gaps = new List<CoverageGap>();
            if (myM365.Count == 0)
            {
                gaps.Add(new("No Microsoft 365 connection", "admin/microsoft365"));
            }
            if (!mine.Any(s => s.Dataset.Contains("firewall", StringComparison.Ordinal) || s.Dataset.StartsWith("unifi.", StringComparison.Ordinal)))
            {
                gaps.Add(new("No firewall logs in the last 8 days", "integrations/unifi"));
            }
            if (myAgents.Any(a => a.Platform?.StartsWith("win", StringComparison.OrdinalIgnoreCase) == true)
                && !mine.Any(s => s.Dataset == "windows.security"))
            {
                gaps.Add(new("Windows agents, but no Windows Security events", "admin/agents"));
            }
            if (myAgents.Count == 0 && myM365.Count == 0 && mine.Count == 0)
            {
                gaps.Add(new("Nothing is being collected", "admin/agents"));
            }
            var myPacks = packs.Where(p => p.Tenant == slug).Select(p => p.PackId).ToHashSet(StringComparer.Ordinal);
            if (!rules.Any(r => (r.Tenant is null || r.Tenant == slug) && (r.PackId is null || myPacks.Contains(r.PackId))))
            {
                gaps.Add(new("No alerts are switched on for this client", "alerts"));
            }

            var last = mine.Count > 0 ? mine.Max(s => s.LastSeen) : (DateTimeOffset?)null;
            rows.Add(new ClientRow(slug, names.GetValueOrDefault(slug, slug), level, f?.All ?? 0, f?.High ?? 0, myCases.Count, due,
                mine.Count(s => now - s.LastSeen < TimeSpan.FromDays(1)), mine.Count, quiet, myAgents.Count(a => a.State == AgentState.Online), myAgents.Count, down,
                m365Status, last, days.Days.GetValueOrDefault(slug), gaps));
        }

        // Server-wide problems; per-client sources and agents are listed above already.
        foreach (var check in report?.Checks ?? [])
        {
            if (check.Level is CheckLevel.Bad or CheckLevel.Warn && check.Name is not ("Log sources" or "Agents"))
            {
                attention.Add(new(check.Level == CheckLevel.Bad ? ClientLevel.Bad : ClientLevel.Warn, $"{check.Name}: {check.Detail}",
                    check.Link ?? "admin/health"));
            }
        }

        return new ClientBoard(now,
            attention.OrderByDescending(a => a.Level).ThenBy(a => a.Tenant ?? "", StringComparer.Ordinal).ToList(),
            rows.OrderByDescending(r => r.Level).ThenBy(r => r.Slug, StringComparer.Ordinal).ToList(),
            error);
    }

    /// <summary><c>min(@timestamp)</c> comes back as epoch milliseconds (it's computed on numbers); a date also works.</summary>
    internal static DateTimeOffset? FirstSeen(object? value) => value switch
    {
        DateTime d => new DateTimeOffset(DateTime.SpecifyKind(d, DateTimeKind.Utc)),
        DateTimeOffset d => d,
        double or float or long or ulong or int or decimal => DateTimeOffset.FromUnixTimeMilliseconds(Convert.ToInt64(value, System.Globalization.CultureInfo.InvariantCulture)),
        _ => null,
    };

    private sealed record DayResults(Dictionary<string, ClientDay> Days, string? Error);

    private async Task<DayResults> DaysAsync(IReadOnlyCollection<string> tenants, DateTimeOffset now, CancellationToken ct)
    {
        var tenantList = tenants.ToList();
        var day = now.AddHours(-24);
        var failedTask = search.RunAsync($"{FailedSignIns} | stats count() as n by tenant", day, now, tenantList, ct);
        var peopleTask = search.RunAsync($"{PeopleSignIns} | stats dc(user) as n by tenant", day, now, tenantList, ct);
        var blockedTask = search.RunAsync($"{Blocked} | stats count() as n by tenant", day, now, tenantList, ct);
        var countriesTask = search.RunAsync($"{CountrySignIns} | stats min(@timestamp) as first by tenant, country", now.AddDays(-30), now, tenantList, ct);
        var failed = await failedTask;
        var people = await peopleTask;
        var blocked = await blockedTask;
        var countries = await countriesTask;
        var error = failed.Error ?? people.Error ?? blocked.Error ?? countries.Error;

        static Dictionary<string, long> Counts(SearchResponse r) =>
            (r.Result?.Rows ?? []).Where(row => row[0] is string).ToDictionary(row => (string)row[0]!, row => Convert.ToInt64(row[1], CultureInfo.InvariantCulture));
        var f = Counts(failed);
        var p = Counts(people);
        var b = Counts(blocked);
        var newCountries = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var row in countries.Result?.Rows ?? [])
        {
            if (row[0] is string tenant && row[1] is string country && country.Length > 0 && FirstSeen(row[2]) is { } first && first >= day)
            {
                (newCountries.TryGetValue(tenant, out var list) ? list : newCountries[tenant] = []).Add(country);
            }
        }
        return new DayResults(tenantList.ToDictionary(t => t, t => new ClientDay(f.GetValueOrDefault(t), p.GetValueOrDefault(t), b.GetValueOrDefault(t),
            newCountries.TryGetValue(t, out var c) ? c.Order(StringComparer.Ordinal).ToList() : [])), error);
    }
}
