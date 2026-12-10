using DreaminGeek.Siem.Data.Entities;
using DreaminGeek.Siem.Query;
using DreaminGeek.Siem.Web.Audit;
using DreaminGeek.Siem.Web.Export;

namespace DreaminGeek.Siem.Tests;

public sealed class AuditTests
{
    private static AuditEntry Entry(string action, string? detail = null) => new()
    {
        At = new DateTimeOffset(2026, 12, 10, 13, 5, 0, TimeSpan.Zero).AddTicks(123_450),
        UserId = Guid.Parse("11111111-2222-3333-4444-555555555555"),
        Actor = "chris@example.com",
        Action = action,
        Tenants = ["acme", "dg"],
        Target = "dataset=windows.security action=logon-failed",
        Detail = detail,
        ClientIp = "192.0.2.10",
        Hash = string.Empty,
    };

    [Fact]
    public void Each_hash_covers_the_previous_one_and_every_field()
    {
        var first = Entry("sign-in");
        first.Hash = AuditLog.ComputeHash(string.Empty, first);
        var second = Entry("search", "7 days; 12 rows");
        second.Hash = AuditLog.ComputeHash(first.Hash, second);

        Assert.Matches("^[0-9a-f]{64}$", second.Hash);
        Assert.Equal(second.Hash, AuditLog.ComputeHash(first.Hash, second));
        // Changing any field, or the entry before it, changes the hash.
        Assert.NotEqual(second.Hash, AuditLog.ComputeHash("0" + first.Hash[1..], second));
        foreach (var edit in new Action<AuditEntry>[]
                 {
                     e => e.Actor = "someone@example.com", e => e.Action = "export.search", e => e.Tenants = ["acme"],
                     e => e.Target = "*", e => e.Detail = "1 row", e => e.ClientIp = "198.51.100.7", e => e.At = e.At.AddSeconds(1),
                     e => e.UserId = null,
                 })
        {
            var changed = Entry("search", "7 days; 12 rows");
            edit(changed);
            Assert.NotEqual(second.Hash, AuditLog.ComputeHash(first.Hash, changed));
        }
    }

    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("a,b", "\"a,b\"")]
    [InlineData("say \"hi\"", "\"say \"\"hi\"\"\"")]
    [InlineData("two\nlines", "\"two\nlines\"")]
    [InlineData("=HYPERLINK(\"http://evil\")", "\"'=HYPERLINK(\"\"http://evil\"\")\"")]
    [InlineData("+1+2", "'+1+2")]
    [InlineData("@SUM(A1)", "'@SUM(A1)")]
    [InlineData("-12.5", "-12.5")]
    [InlineData("", "")]
    public void Csv_fields_are_quoted_and_formulas_defused(string value, string expected) =>
        Assert.Equal(expected, Csv.Field(value));

    [Fact]
    public void The_header_keeps_field_names_as_they_are() =>
        Assert.Equal("@timestamp,host.name,\"a,b\"\r\n", Csv.Header(["@timestamp", "host.name", "a,b"]));

    [Fact]
    public void An_export_lifts_the_row_cap_and_the_default_event_limit()
    {
        var parser = new PipeParser();
        var compiler = new ClickHouseCompiler("dgsiem");
        var from = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        var request = new QueryRequest("dataset=syslog", from, from.AddDays(1), ["acme"]);

        Assert.Equal(1000, compiler.Compile(parser.Parse(request.Query), request).RowLimit);
        Assert.Equal(100_000, compiler.Compile(parser.Parse(request.Query), request with { RowCap = 100_000 }).RowLimit);
        Assert.Equal(50, compiler.Compile(parser.Parse("dataset=syslog | head 50"), request with { Query = "dataset=syslog | head 50", RowCap = 100_000 }).RowLimit);
        // Without the export cap, head can't go past the usual maximum.
        Assert.Equal(10_000, compiler.Compile(parser.Parse("dataset=syslog | head 50000"), request with { Query = "dataset=syslog | head 50000" }).RowLimit);
    }
}

public sealed class OffboardingTests
{
    [Theory]
    [InlineData("acme-20261210-160949.zip", "acme")]
    [InlineData("acme-west-20261210-160949.zip", "acme-west")]
    [InlineData("../acme-20261210-160949.zip", null)]
    [InlineData("acme-20261210-160949.zip.partial", null)]
    [InlineData("Acme-20261210-160949.zip", null)]
    [InlineData("acme.zip", null)]
    [InlineData("config/dg-siem-20261210.tar", null)]
    public void Export_file_names_are_checked_and_give_the_tenant(string file, string? slug) =>
        Assert.Equal(slug, DreaminGeek.Siem.Web.Admin.TenantOffboarding.SlugOfExport(file));
}
