using System.Globalization;
using System.Net;
using System.Text;
using DreaminGeek.Siem.Data.Entities;

namespace DreaminGeek.Siem.Web.Cases;

/// <summary>
/// A case as one self-contained HTML page, laid out for printing or saving as PDF: the facts, the notification
/// questions, the summary and resolution, and the whole timeline with the evidence attached to it.
/// </summary>
public static class CaseReport
{
    public static string Html(CaseDetail c, DateTimeOffset generatedAt, string? product = "DG SIEM")
    {
        ArgumentNullException.ThrowIfNull(c);
        var sb = new StringBuilder();
        sb.Append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
          .Append("<title>Case ").Append(c.Number).Append(": ").Append(E(c.Title)).Append("</title><style>").Append(Css).Append("</style></head><body>");

        sb.Append("<header><p class=\"kicker\">Incident case ").Append(c.Number).Append(" · ").Append(E(c.TenantName)).Append(" (").Append(E(c.Tenant)).Append(")</p>")
          .Append("<h1>").Append(E(c.Title)).Append("</h1>")
          .Append("<p class=\"meta\">Status <b>").Append(c.Status).Append("</b> · severity <b>").Append(c.Severity).Append("</b> · opened ")
          .Append(T(c.OpenedAt)).Append(" by ").Append(E(c.OpenedBy));
        if (c.ClosedAt is { } closed)
        {
            sb.Append(" · closed ").Append(T(closed));
        }
        sb.Append("</p></header>");

        sb.Append("<section><h2>Notification</h2><table class=\"facts\">")
          .Append(Row("Became aware", T(c.AwareAt)))
          .Append(Row("Customer information accessed or used without authorization", Answer(c.SensitiveInfo)))
          .Append(Row("Notice to affected individuals required", Answer(c.NoticeRequired)));
        if (c.NoticeSentAt is { } sent)
        {
            sb.Append(Row("Notice sent", T(sent)));
        }
        else if (c.NoticeDue is { } due)
        {
            sb.Append(Row("Notice due by", T(due) + " (30 days after becoming aware)"));
        }
        sb.Append("</table></section>");

        sb.Append("<section><h2>Summary</h2>").Append(Para(c.Summary, "No summary yet.")).Append("</section>");
        sb.Append("<section><h2>Resolution</h2>").Append(Para(c.Resolution, c.Status == CaseStatus.Closed ? "None recorded." : "Not resolved yet.")).Append("</section>");

        sb.Append("<section><h2>Timeline</h2><p class=\"note\">Times are UTC. Entries are only ever added, never changed.</p><ol class=\"timeline\">");
        foreach (var e in c.Entries)
        {
            sb.Append("<li class=\"").Append(e.Kind.ToString().ToLowerInvariant()).Append("\"><div class=\"when\">").Append(T(e.At)).Append("<br><span>")
              .Append(E(e.Actor)).Append("</span></div><div class=\"what\"><p class=\"kind\">").Append(Kind(e.Kind)).Append("</p><p class=\"text\">")
              .Append(E(e.Text)).Append("</p>");
            if (e.Evidence is { } ev)
            {
                Evidence(sb, e.Kind, ev);
            }
            sb.Append("</div></li>");
        }
        sb.Append("</ol></section>");

        sb.Append("<footer>Generated ").Append(T(generatedAt)).Append(" by ").Append(E(product ?? "DG SIEM"))
          .Append(". Evidence shows at most ").Append(CaseService.SnapshotRows).Append(" rows per search or alert, as they were when attached.</footer>");
        sb.Append("</body></html>");
        return sb.ToString();
    }

    private static void Evidence(StringBuilder sb, CaseEntryKind kind, CaseEvidence ev)
    {
        if (ev.Query is { Length: > 0 } q)
        {
            sb.Append("<p class=\"query\"><code>").Append(E(q)).Append("</code></p>");
        }
        if (ev.From is { } from && ev.To is { } to)
        {
            sb.Append("<p class=\"small\">").Append(T(from)).Append(" to ").Append(T(to));
            if (ev.Results is { } r)
            {
                sb.Append(" · ").Append(r.Total.ToString("N0", CultureInfo.InvariantCulture)).Append(r.Total == 1 ? " result" : " results")
                  .Append(r.More ? $", first {r.Rows.Count.ToString(CultureInfo.InvariantCulture)} shown" : "");
            }
            sb.Append("</p>");
        }
        if (ev.Results is { Rows.Count: > 0 } t)
        {
            Table(sb, t.Columns, t.Rows);
        }
        if (kind == CaseEntryKind.Event && ev.Fields is { Count: > 0 } fields)
        {
            sb.Append("<table class=\"data fields\"><tbody>");
            foreach (var f in fields)
            {
                if (f.Count == 2 && f[0] != "raw")
                {
                    sb.Append("<tr><th>").Append(E(f[0])).Append("</th><td>").Append(E(f[1])).Append("</td></tr>");
                }
            }
            sb.Append("</tbody></table>");
        }
        if (ev.Raw is { Length: > 0 } raw)
        {
            sb.Append("<pre>").Append(E(raw)).Append("</pre>");
        }
    }

    private static void Table(StringBuilder sb, IReadOnlyList<string> columns, IReadOnlyList<IReadOnlyList<string>> rows)
    {
        sb.Append("<table class=\"data\"><thead><tr>");
        foreach (var col in columns)
        {
            sb.Append("<th>").Append(E(col)).Append("</th>");
        }
        sb.Append("</tr></thead><tbody>");
        foreach (var row in rows)
        {
            sb.Append("<tr>");
            foreach (var v in row)
            {
                sb.Append("<td>").Append(E(v)).Append("</td>");
            }
            sb.Append("</tr>");
        }
        sb.Append("</tbody></table>");
    }

    public static string Kind(CaseEntryKind kind) => kind switch
    {
        CaseEntryKind.Note => "Note",
        CaseEntryKind.Change => "Change",
        CaseEntryKind.Alert => "Alert attached",
        CaseEntryKind.Search => "Search attached",
        CaseEntryKind.Event => "Event attached",
        _ => kind.ToString(),
    };

    public static string Answer(CaseAnswer a) => a switch
    {
        CaseAnswer.Yes => "Yes",
        CaseAnswer.No => "No",
        _ => "Not determined yet",
    };

    private static string Row(string label, string value) => $"<tr><th>{E(label)}</th><td>{E(value)}</td></tr>";

    private static string Para(string? text, string empty) => string.IsNullOrWhiteSpace(text)
        ? $"<p class=\"empty\">{E(empty)}</p>"
        : string.Concat(text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).Select(l => $"<p>{E(l)}</p>"));

    private static string T(DateTimeOffset t) => CaseService.Time(t);

    private static string E(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);

    internal const string Css = """
        :root { --ink: #1d2430; --muted: #5d6777; --rule: #d9dde4; --accent: #9a5b00; --wash: #f5f6f8; }
        * { box-sizing: border-box; }
        body { margin: 0 auto; max-width: 60rem; padding: 2.5rem 1.5rem 3rem; color: var(--ink); background: #fff;
               font: 15px/1.55 "IBM Plex Sans", "Segoe UI", system-ui, sans-serif; }
        header { border-bottom: 2px solid var(--ink); padding-bottom: 1rem; margin-bottom: 1.5rem; }
        .kicker { margin: 0; color: var(--accent); font-weight: 600; }
        h1 { font-size: 1.75rem; line-height: 1.2; margin: .25rem 0 .5rem; }
        h2 { font-size: 1.05rem; margin: 1.75rem 0 .5rem; padding-bottom: .25rem; border-bottom: 1px solid var(--rule); }
        .meta, .note, .small, footer { color: var(--muted); font-size: .875rem; }
        .meta b { color: var(--ink); }
        p { margin: .35rem 0; max-width: 46rem; }
        .empty { color: var(--muted); font-style: italic; }
        table { border-collapse: collapse; width: 100%; }
        .facts th { text-align: left; font-weight: 500; color: var(--muted); width: 22rem; padding: .3rem 1rem .3rem 0; vertical-align: top; }
        .facts td { padding: .3rem 0; font-weight: 600; }
        .timeline { list-style: none; padding: 0; margin: 0; }
        .timeline > li { display: grid; grid-template-columns: 10.5rem 1fr; gap: 1rem; padding: .75rem 0; border-top: 1px solid var(--rule); break-inside: avoid-page; }
        .when { font-size: .8125rem; color: var(--muted); }
        .when span { word-break: break-all; }
        .kind { margin: 0; font-size: .75rem; font-weight: 600; color: var(--accent); }
        .text { margin: .1rem 0 .4rem; white-space: pre-wrap; }
        li.change .text { color: var(--muted); }
        .query code { display: block; background: var(--wash); padding: .4rem .6rem; border-radius: 3px; font: 12.5px/1.45 "IBM Plex Mono", Consolas, monospace; white-space: pre-wrap; word-break: break-word; }
        .data { font-size: .75rem; margin: .4rem 0; }
        .data th, .data td { border: 1px solid var(--rule); padding: .2rem .35rem; text-align: left; vertical-align: top; word-break: break-word; }
        .data thead th { background: var(--wash); }
        .fields th { width: 14rem; font-weight: 500; color: var(--muted); }
        pre { background: var(--wash); padding: .5rem .6rem; font: 11.5px/1.4 "IBM Plex Mono", Consolas, monospace; white-space: pre-wrap; word-break: break-all; }
        footer { margin-top: 2.5rem; padding-top: .75rem; border-top: 1px solid var(--rule); }
        @media print { body { padding: 0; max-width: none; font-size: 11pt; } a { color: inherit; } }
        @page { margin: 16mm 14mm; }
        """;
}
