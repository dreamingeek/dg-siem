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
    [InlineData(ClientOverview.PeopleSignIns + " country=* | stats min(@timestamp) as first by tenant, country")]
    public void Board_searches_compile_and_stay_in_the_tenants(string query)
    {
        var now = DateTimeOffset.UtcNow;
        var compiled = new ClickHouseCompiler("dgsiem").Compile(new PipeParser().Parse(query), new QueryRequest(query, now.AddDays(-1), now, ["acme"]));
        Assert.Contains("tenant_id IN", compiled.Sql, StringComparison.Ordinal);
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
