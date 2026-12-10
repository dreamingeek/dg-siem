using DreaminGeek.Siem.Data.Entities;
using DreaminGeek.Siem.Web.Cases;

namespace DreaminGeek.Siem.Tests;

public sealed class CaseTests
{
    private static readonly DateTimeOffset Aware = new(2026, 12, 1, 9, 30, 0, TimeSpan.Zero);

    private static CaseDetail Case(CaseStatus status = CaseStatus.Investigating, CaseAnswer notice = CaseAnswer.Unknown, DateTimeOffset? sent = null,
        IReadOnlyList<CaseEntryView>? entries = null) =>
        new(Guid.NewGuid(), 7, "acme", "Acme Wealth", "Mailbox takeover <script>alert(1)</script>", status, AlertSeverity.High,
            "Forwarding rule found.\nPassword reset.", null, Aware, CaseAnswer.Unknown, notice, sent, "chris@example.com", Aware, Aware, null, entries ?? []);

    [Fact]
    public void Notice_is_due_30_days_after_becoming_aware_until_sent_ruled_out_or_closed()
    {
        Assert.Equal(Aware.AddDays(30), Case().NoticeDue);
        Assert.Equal(Aware.AddDays(30), Case(notice: CaseAnswer.Yes).NoticeDue);
        Assert.Null(Case(notice: CaseAnswer.No).NoticeDue);
        Assert.Null(Case(notice: CaseAnswer.Yes, sent: Aware.AddDays(3)).NoticeDue);
        Assert.Null(Case(status: CaseStatus.Closed).NoticeDue);
    }

    [Fact]
    public void Report_escapes_everything_and_includes_the_evidence()
    {
        var evidence = new CaseEvidence
        {
            Query = "dataset=m365.exchange action=New-InboxRule",
            From = Aware.AddHours(-1),
            To = Aware,
            Results = new CaseTable(["user.name", "m365.forward_to"], [["bwong@example.com", "<img src=x onerror=alert(1)>"]], 1, false),
        };
        var html = CaseReport.Html(Case(entries:
        [
            new(1, Aware, "chris@example.com", CaseEntryKind.Change, "Opened the case (High severity).", null),
            new(2, Aware.AddMinutes(5), "chris@example.com", CaseEntryKind.Search, "Search: inbox rules", evidence),
            new(3, Aware.AddMinutes(9), "chris@example.com", CaseEntryKind.Note, "Called the client & reset the password.", null),
        ]), Aware.AddDays(1));

        Assert.DoesNotContain("<script>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<img", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
        Assert.Contains("Incident case 7", html, StringComparison.Ordinal);
        Assert.Contains("Notice due by", html, StringComparison.Ordinal);
        Assert.Contains("2026-12-31 09:30 UTC", html, StringComparison.Ordinal);
        Assert.Contains("dataset=m365.exchange action=New-InboxRule", html, StringComparison.Ordinal);
        Assert.Contains("Called the client &amp; reset the password.", html, StringComparison.Ordinal);
        Assert.Contains("<p>Password reset.</p>", html, StringComparison.Ordinal);
        // Chronological, as a record should be.
        Assert.True(html.IndexOf("Opened the case", StringComparison.Ordinal) < html.IndexOf("Called the client", StringComparison.Ordinal));
    }

    [Fact]
    public void Evidence_round_trips_and_bad_json_is_ignored()
    {
        var e = new CaseEvidence { EventId = Guid.NewGuid(), Host = "dc1", Fields = [["user.name", "jdoe"]], Raw = "line", Severity = AlertSeverity.Critical };
        var back = CaseService.ReadEvidence(System.Text.Json.JsonSerializer.Serialize(e, CaseService.Json));
        Assert.Equal(e.EventId, back!.EventId);
        Assert.Equal("jdoe", back.Fields![0][1]);
        Assert.Equal(AlertSeverity.Critical, back.Severity);
        Assert.Null(CaseService.ReadEvidence("{not json"));
        Assert.Null(CaseService.ReadEvidence(null));
    }
}
