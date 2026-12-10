using DreaminGeek.Siem.Data.Entities;
using DreaminGeek.Siem.Query;
using DreaminGeek.Siem.Web.Overview;

namespace DreaminGeek.Siem.Tests;

public sealed class ClientOverviewTests
{
    [Theory]
    [InlineData(ClientOverview.FailedSignIns + " | stats count() as n by tenant")]
    [InlineData(ClientOverview.PeopleSignIns + " | stats dc(user) as n by tenant")]
    [InlineData(ClientOverview.Blocked + " | stats count() as n by tenant")]
    [InlineData(ClientOverview.CountrySignIns + " | stats min(@timestamp) as first by tenant, country")]
    public void Board_searches_compile_and_stay_in_the_tenants(string query)
    {
        var now = DateTimeOffset.UtcNow;
        var compiled = new ClickHouseCompiler("dgsiem").Compile(new PipeParser().Parse(query), new QueryRequest(query, now.AddDays(-1), now, ["acme"]));
        Assert.Contains("tenant_id IN", compiled.Sql, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(ClientOverview.PeopleSignIns)]
    [InlineData(ClientOverview.CountrySignIns)]
    public void Board_lookbacks_stay_off_the_fields_map_where_they_can(string filter)
    {
        // The 30-day and monthly searches must narrow by dataset (the sort key) and plain columns; only the country may come from the map.
        var now = DateTimeOffset.UtcNow;
        var sql = new ClickHouseCompiler("dgsiem").Compile(new PipeParser().Parse(filter + " | stats count()"), new QueryRequest(filter, now.AddDays(-30), now, ["acme"])).Sql;
        Assert.Contains("event_dataset", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("winlog", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("event.category", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void First_seen_reads_epoch_milliseconds_and_dates()
    {
        var t = new DateTimeOffset(2026, 12, 10, 16, 3, 56, TimeSpan.Zero);
        Assert.Equal(t, ClientOverview.FirstSeen((double)t.ToUnixTimeMilliseconds()));
        Assert.Equal(t, ClientOverview.FirstSeen(t.UtcDateTime));
        Assert.Null(ClientOverview.FirstSeen("x"));
    }

    [Fact]
    public void Monthly_report_escapes_and_summarises()
    {
        var from = new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero);
        var m = new ClientMonth("acme", "Acme <b>Wealth</b>", new DateOnly(2026, 11, 1), from, from.AddMonths(1), 123456,
            [("windows.security", 100000), ("m365.entra", 23456)],
            [new ReportSource("windows.security", "dc1", 100000, 719)], 42, 9, [("US", 300), ("DE", 2)], 1500,
            [new ReportAlert("Repeated failed sign-ins", AlertSeverity.High, 3, from.AddDays(3), from.AddDays(9))],
            [new ReportCase(4, "Phish <script>", CaseStatus.Closed, AlertSeverity.High, from.AddDays(9), from.AddDays(10), CaseAnswer.No, null)],
            ["contoso.example.com"], 23456, [new ReportAgent("acme-log-col", "0.8.2", "linux-x64", from.AddDays(29))], 30, 29,
            [new CoverageGap("No firewall logs in the last 8 days", "x")], []);
        var html = ClientReport.Html(m, from.AddMonths(1).AddHours(2));
        Assert.DoesNotContain("<script>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<b>Wealth", html, StringComparison.Ordinal);
        Assert.Contains("November 2026", html, StringComparison.Ordinal);
        Assert.Contains("123,456", html, StringComparison.Ordinal);
        Assert.Contains("29/30", html, StringComparison.Ordinal);
        Assert.Contains("US (300), DE (2)", html, StringComparison.Ordinal);
        Assert.Contains("719 of 720", html, StringComparison.Ordinal);
        Assert.Contains("not required", html, StringComparison.Ordinal);
        Assert.Contains("No firewall logs", html, StringComparison.Ordinal);
        Assert.DoesNotContain("month in progress", html, StringComparison.Ordinal);
    }
}
