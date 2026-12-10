using System.Globalization;
using System.Net;
using System.Text;
using ClickHouse.Driver;
using ClickHouse.Driver.ADO.Parameters;
using DreaminGeek.Siem.Data;
using DreaminGeek.Siem.Data.Entities;
using DreaminGeek.Siem.Storage.ClickHouse;
using DreaminGeek.Siem.Web.Audit;
using DreaminGeek.Siem.Web.Backups;
using DreaminGeek.Siem.Web.Cases;
using DreaminGeek.Siem.Web.Search;
using DreaminGeek.Siem.Web.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace DreaminGeek.Siem.Web.Overview;

public sealed record ReportSource(string Dataset, string Host, long Events, int Hours);

public sealed record ReportAlert(string Rule, AlertSeverity Severity, int Count, DateTimeOffset First, DateTimeOffset Last);

public sealed record ReportCase(int Number, string Title, CaseStatus Status, AlertSeverity Severity, DateTimeOffset OpenedAt, DateTimeOffset? ClosedAt,
    CaseAnswer NoticeRequired, DateTimeOffset? NoticeSentAt);

public sealed record ReportAgent(string Name, string? Version, string? Platform, DateTimeOffset? LastSeen);

/// <summary>One client's month, for the monthly summary they can be sent (or that goes in their compliance file).</summary>
public sealed record ClientMonth(
    string Slug, string Name, DateOnly Month, DateTimeOffset From, DateTimeOffset To, long Events, IReadOnlyList<(string Dataset, long Events)> Datasets,
    IReadOnlyList<ReportSource> Sources, long FailedSignIns, long PeopleSignedIn, IReadOnlyList<(string Country, long SignIns)> Countries, long Blocked,
    IReadOnlyList<ReportAlert> Alerts, IReadOnlyList<ReportCase> Cases, IReadOnlyList<string> Microsoft365, long Microsoft365Records,
    IReadOnlyList<ReportAgent> Agents, int BackupNights, int BackupNightsOk, IReadOnlyList<CoverageGap> Gaps, IReadOnlyList<string> Errors);

/// <summary>The monthly client summary: what was collected, watched, alerted on and handled for one client in one month.</summary>
public sealed class ClientReport(
    IDbContextFactory<SiemDbContext> dbFactory,
    SearchService search,
    ClickHouseClient clickHouse,
    IOptions<ClickHouseOptions> clickHouseOptions,
    BackupService backups,
    ClientOverview overview,
    TenantAccess access,
    AuditLog audit)
{
    public async Task<ClientMonth?> BuildAsync(UserAccess? caller, string slug, DateOnly month, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, "Only global admins can produce client reports.", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var tenant = await db.Tenants.AsNoTracking().SingleOrDefaultAsync(t => t.Slug == slug, ct);
        if (tenant is null)
        {
            return null;
        }
        var from = new DateTimeOffset(month.Year, month.Month, 1, 0, 0, 0, TimeSpan.Zero);
        var to = from.AddMonths(1);
        var now = DateTimeOffset.UtcNow;
        var until = to < now ? to : now;
        string[] tenants = [slug];
        var errors = new List<string>();

        async Task<IReadOnlyList<object?[]>> Run(string query)
        {
            var r = await search.RunAsync(query, from, until, tenants, ct);
            if (r.Error is { } e)
            {
                errors.Add(e);
            }
            return r.Result?.Rows ?? [];
        }
        static long N(object? v) => Convert.ToInt64(v ?? 0, CultureInfo.InvariantCulture);

        var datasets = (await Run("* | stats count() as n by dataset | sort -n")).Select(r => ((string)r[0]!, N(r[1]))).ToList();
        var failed = (await Run($"{ClientOverview.FailedSignIns} | stats count() as n")).Select(r => N(r[0])).FirstOrDefault();
        var people = (await Run($"{ClientOverview.PeopleSignIns} | stats dc(user) as n")).Select(r => N(r[0])).FirstOrDefault();
        var countries = (await Run($"{ClientOverview.PeopleSignIns} country=* | stats count() as n by country | sort -n"))
            .Select(r => ((string)r[0]!, N(r[1]))).ToList();
        var blocked = (await Run($"{ClientOverview.Blocked} | stats count() as n")).Select(r => N(r[0])).FirstOrDefault();

        var sources = new List<ReportSource>();
        try
        {
            ClickHouseParameterCollection parameters =
            [
                new ClickHouseDbParameter { ParameterName = "tenant", Value = slug, ClickHouseType = "String" },
                new ClickHouseDbParameter { ParameterName = "from", Value = from.UtcDateTime, ClickHouseType = "DateTime('UTC')" },
                new ClickHouseDbParameter { ParameterName = "to", Value = until.UtcDateTime, ClickHouseType = "DateTime('UTC')" },
            ];
            await using var reader = await clickHouse.ExecuteReaderAsync(
                $"SELECT event_dataset, host, toInt64(sum(events)), toInt32(uniqExact(hour)) FROM {clickHouseOptions.Value.Database}.source_activity " +
                "WHERE tenant_id = {tenant:String} AND hour >= {from:DateTime('UTC')} AND hour < {to:DateTime('UTC')} GROUP BY event_dataset, host ORDER BY event_dataset, host",
                parameters, cancellationToken: ct);
            while (await reader.ReadAsync(ct))
            {
                sources.Add(new ReportSource(reader.GetString(0), reader.GetString(1), reader.GetInt64(2), reader.GetInt32(3)));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            errors.Add("Sources: " + ex.Message);
        }

        var firings = await db.AlertFirings.AsNoTracking().Include(f => f.AlertRule)
            .Where(f => f.TenantSlug == slug && f.FiredAt >= from && f.FiredAt < to).ToListAsync(ct);
        var alerts = firings.GroupBy(f => f.AlertRule.Name)
            .Select(g => new ReportAlert(g.Key, g.Max(f => f.Severity), g.Count() + g.Sum(f => f.SuppressedCount), g.Min(f => f.FiredAt), g.Max(f => f.FiredAt)))
            .OrderByDescending(a => a.Severity).ThenByDescending(a => a.Count).ToList();
        var cases = await db.Cases.AsNoTracking().Where(c => c.TenantId == tenant.Id && c.OpenedAt < to && (c.ClosedAt == null || c.ClosedAt >= from))
            .OrderBy(c => c.Number)
            .Select(c => new ReportCase(c.Number, c.Title, c.Status, c.Severity, c.OpenedAt, c.ClosedAt, c.NoticeRequired, c.NoticeSentAt)).ToListAsync(ct);
        var m365 = await db.Microsoft365Connections.AsNoTracking().Where(c => c.TenantId == tenant.Id)
            .Select(c => (c.Name ?? c.DirectoryId) + (c.Enabled ? "" : " (paused)")).ToListAsync(ct);
        var m365Records = m365.Count == 0 ? 0 : datasets.Where(d => d.Item1.StartsWith("m365.", StringComparison.Ordinal)).Sum(d => d.Item2);
        var agents = await db.Agents.AsNoTracking().Where(a => a.TenantId == tenant.Id && a.RevokedAt == null).OrderBy(a => a.Name)
            .Select(a => new ReportAgent(a.Name, a.Version, a.Platform, a.LastSeenAt)).ToListAsync(ct);

        // Backups are of the whole server, so they cover every client: nights in the month with a good run.
        var runs = (await backups.GetStateAsync(ct)).Runs.Where(r => r.StartedAt >= from && r.StartedAt < to).ToList();
        var nights = runs.GroupBy(r => DateOnly.FromDateTime(r.StartedAt.UtcDateTime)).ToList();

        var board = await overview.BuildAsync(caller, tenants, ct);
        var gaps = board.Clients.Count > 0 ? board.Clients[0].Gaps : [];

        audit.Record(caller, "report.client", [slug], $"{month:yyyy-MM}");
        return new ClientMonth(slug, tenant.Name, month, from, until, datasets.Sum(d => d.Item2), datasets, sources, failed, people, countries, blocked,
            alerts, cases, m365, m365Records, agents, nights.Count, nights.Count(n => n.Any(r => r.Error is null)), gaps, errors);
    }

    public static string Html(ClientMonth m, DateTimeOffset generatedAt)
    {
        ArgumentNullException.ThrowIfNull(m);
        var monthName = new DateTime(m.Month.Year, m.Month.Month, 1).ToString("MMMM yyyy", CultureInfo.InvariantCulture);
        var hoursInMonth = (int)Math.Round((m.To - m.From).TotalHours);
        var sb = new StringBuilder();
        sb.Append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
          .Append("<title>").Append(E(m.Name)).Append(": security monitoring, ").Append(monthName).Append("</title><style>").Append(CaseReport.Css).Append(Extra)
          .Append("</style></head><body>");
        sb.Append("<header><p class=\"kicker\">Security monitoring summary · ").Append(monthName).Append("</p><h1>").Append(E(m.Name)).Append("</h1>")
          .Append("<p class=\"meta\">").Append(T(m.From)).Append(" to ").Append(T(m.To)).Append(m.To < m.From.AddMonths(1) ? " (month in progress)" : "").Append("</p></header>");

        sb.Append("<section class=\"glance\">")
          .Append(Fig(N(m.Events), "events collected"))
          .Append(Fig(m.Sources.Count.ToString(CultureInfo.InvariantCulture), "sources reporting"))
          .Append(Fig(m.Alerts.Sum(a => a.Count).ToString(CultureInfo.InvariantCulture), "alerts"))
          .Append(Fig(m.Cases.Count.ToString(CultureInfo.InvariantCulture), m.Cases.Count == 1 ? "incident case" : "incident cases"))
          .Append(Fig(m.BackupNights == 0 ? "–" : $"{m.BackupNightsOk}/{m.BackupNights}", "nights backed up"))
          .Append("</section>");

        sb.Append("<section><h2>Sign-ins and blocked traffic</h2><table class=\"facts\">")
          .Append(Row("Failed sign-ins", N(m.FailedSignIns)))
          .Append(Row("People who signed in", N(m.PeopleSignedIn)))
          .Append(Row("Sign-in countries", m.Countries.Count == 0 ? "none recorded" : string.Join(", ", m.Countries.Select(c => $"{c.Country} ({N(c.SignIns)})"))))
          .Append(Row("Blocked connections", N(m.Blocked)))
          .Append("</table></section>");

        sb.Append("<section><h2>Alerts</h2>");
        if (m.Alerts.Count == 0)
        {
            sb.Append("<p class=\"empty\">No alerts fired.</p>");
        }
        else
        {
            sb.Append("<table class=\"data\"><thead><tr><th>Alert</th><th>Severity</th><th>Times</th><th>First</th><th>Last</th></tr></thead><tbody>");
            foreach (var a in m.Alerts)
            {
                sb.Append("<tr><td>").Append(E(a.Rule)).Append("</td><td>").Append(a.Severity).Append("</td><td>").Append(a.Count)
                  .Append("</td><td>").Append(T(a.First)).Append("</td><td>").Append(T(a.Last)).Append("</td></tr>");
            }
            sb.Append("</tbody></table>");
        }
        sb.Append("</section>");

        sb.Append("<section><h2>Incident cases</h2>");
        if (m.Cases.Count == 0)
        {
            sb.Append("<p class=\"empty\">No incidents this month.</p>");
        }
        else
        {
            sb.Append("<table class=\"data\"><thead><tr><th>Case</th><th>Title</th><th>Severity</th><th>Status</th><th>Opened</th><th>Closed</th><th>Notice</th></tr></thead><tbody>");
            foreach (var c in m.Cases)
            {
                sb.Append("<tr><td>").Append(c.Number).Append("</td><td>").Append(E(c.Title)).Append("</td><td>").Append(c.Severity).Append("</td><td>")
                  .Append(c.Status).Append("</td><td>").Append(T(c.OpenedAt)).Append("</td><td>").Append(c.ClosedAt is { } closed ? T(closed) : "")
                  .Append("</td><td>").Append(c.NoticeSentAt is { } sent ? "sent " + T(sent) : E(CaseReport.Answer(c.NoticeRequired) switch
                  {
                      "Yes" => "required",
                      "No" => "not required",
                      _ => "not determined",
                  })).Append("</td></tr>");
            }
            sb.Append("</tbody></table>");
        }
        sb.Append("</section>");

        sb.Append("<section><h2>What was monitored</h2>");
        if (m.Sources.Count == 0)
        {
            sb.Append("<p class=\"empty\">No sources sent events this month.</p>");
        }
        else
        {
            sb.Append("<table class=\"data\"><thead><tr><th>Source</th><th>Kind</th><th>Events</th><th>Hours with events</th></tr></thead><tbody>");
            foreach (var s in m.Sources)
            {
                sb.Append("<tr><td>").Append(E(s.Host)).Append("</td><td>").Append(E(s.Dataset)).Append("</td><td>").Append(N(s.Events)).Append("</td><td>")
                  .Append(s.Hours).Append(" of ").Append(hoursInMonth).Append("</td></tr>");
            }
            sb.Append("</tbody></table><p class=\"note\">Some sources only send when something happens, so fewer hours with events isn't always a gap.</p>");
        }
        sb.Append("<table class=\"facts\">")
          .Append(Row("Microsoft 365", m.Microsoft365.Count == 0 ? "not connected" : $"{string.Join(", ", m.Microsoft365)}: {N(m.Microsoft365Records)} audit records"))
          .Append(Row("Collectors", m.Agents.Count == 0 ? "none" : string.Join(", ", m.Agents.Select(a => $"{a.Name} ({a.Version ?? "?"})"))))
          .Append("</table></section>");

        if (m.Gaps.Count > 0)
        {
            sb.Append("<section><h2>Not covered yet</h2><ul>");
            foreach (var g in m.Gaps)
            {
                sb.Append("<li>").Append(E(g.Text)).Append("</li>");
            }
            sb.Append("</ul></section>");
        }
        if (m.Errors.Count > 0)
        {
            sb.Append("<p class=\"note\">Some figures couldn't be read: ").Append(E(string.Join("; ", m.Errors.Distinct()))).Append("</p>");
        }
        sb.Append("<footer>Generated ").Append(T(generatedAt)).Append(" by DG SIEM. Times are UTC.</footer></body></html>");
        return sb.ToString();
    }

    private const string Extra = """
        .glance { display: grid; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); gap: .75rem; margin: 1.25rem 0 .5rem; }
        .glance div { border: 1px solid var(--rule); border-radius: 4px; padding: .6rem .75rem; }
        .glance b { display: block; font-size: 1.5rem; line-height: 1.2; }
        .glance span { color: var(--muted); font-size: .8125rem; }
        ul { margin: .25rem 0; padding-left: 1.25rem; }
        """;

    private static string Fig(string value, string label) => $"<div><b>{E(value)}</b><span>{E(label)}</span></div>";

    private static string Row(string label, string value) => $"<tr><th>{E(label)}</th><td>{E(value)}</td></tr>";

    private static string N(long n) => n.ToString("N0", CultureInfo.InvariantCulture);

    private static string T(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

    private static string E(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);
}
