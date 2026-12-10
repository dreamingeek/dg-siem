using System.Globalization;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using DreaminGeek.Siem.Query;
using DreaminGeek.Siem.Web.Admin;
using DreaminGeek.Siem.Web.Alerts;
using DreaminGeek.Siem.Web.Audit;
using DreaminGeek.Siem.Web.Search;
using DreaminGeek.Siem.Web.Security;

namespace DreaminGeek.Siem.Web.Export;

/// <summary>
/// Downloads for handing evidence to someone else (an examiner, a client): search results, alert history and the
/// audit log, as CSV or JSON. Every export is itself recorded in the audit log.
/// </summary>
public static class ExportEndpoints
{
    public static void MapExportApi(this IEndpointRouteBuilder app)
    {
        // GET /api/v1/export/search?q=...&earliest=-7d&latest=now&tenant=acme&format=csv
        app.MapGet("/api/v1/export/search", async (string? q, string? earliest, string? latest, string? from, string? to, string? tenant,
            string? format, ClaimsPrincipal user, TenantAccess access, SearchService search, AuditLog audit, CancellationToken ct) =>
        {
            var caller = await access.GetAsync(user, ct);
            if (caller is null)
            {
                return Results.Unauthorized();
            }
            var tenants = TenantAccess.Narrow(caller, string.IsNullOrEmpty(tenant) ? null : [tenant]);
            if (tenants.Count == 0)
            {
                return Results.Problem("You don't have access to that tenant.", statusCode: StatusCodes.Status403Forbidden);
            }
            if (!TryRange(from ?? earliest, to ?? latest, TimeSpan.FromHours(24), out var start, out var end))
            {
                return Results.BadRequest(new { error = "The time range must be like -15m, -24h, now, or an ISO timestamp." });
            }

            var response = await search.ExportAsync(q ?? string.Empty, start, end, tenants, ct);
            if (response.Result is not { } result)
            {
                return Results.BadRequest(new { error = response.Error });
            }
            var json = string.Equals(format, "json", StringComparison.OrdinalIgnoreCase);
            audit.Record(caller, AuditActions.ExportSearch, tenants, q,
                $"{Range(start, end)}; {result.Rows.Count} rows{(result.Truncated ? " (capped)" : "")}; {(json ? "JSON" : "CSV")}");

            var rows = result.Rows.Select(r => r.Select(SearchService.Format).ToList()).ToList();
            return json
                ? Download(JsonRows(result.Columns, rows), "application/json", Csv.FileName("search", "json"))
                : Download(CsvRows(result.Columns, rows), "text/csv", Csv.FileName("search", "csv"));
        }).RequireAuthorization();

        // GET /api/v1/export/alerts?from=2026-11-01&to=2026-12-01&rule=<id>&tenant=acme&format=csv
        app.MapGet("/api/v1/export/alerts", async (string? from, string? to, Guid? rule, string? tenant, string? format,
            ClaimsPrincipal user, TenantAccess access, AlertAdminService alerts, AuditLog audit, CancellationToken ct) =>
        {
            var caller = await access.GetAsync(user, ct);
            if (caller is null)
            {
                return Results.Unauthorized();
            }
            if (!TryRange(from, to, TimeSpan.FromDays(30), out var start, out var end))
            {
                return Results.BadRequest(new { error = "The time range must be like -30d, now, or an ISO timestamp." });
            }
            IReadOnlyList<AlertFiringView> firings;
            try
            {
                firings = await alerts.HistoryForExportAsync(caller, start, end, rule, tenant, ct);
            }
            catch (AdminException ex)
            {
                return Results.Problem(ex.Message, statusCode: StatusCodes.Status403Forbidden);
            }
            var json = string.Equals(format, "json", StringComparison.OrdinalIgnoreCase);
            audit.Record(caller, AuditActions.ExportAlerts, firings.Select(f => f.Tenant).Distinct(),
                rule is null ? "all alerts" : firings.Count > 0 ? firings[0].RuleName : rule.ToString(),
                $"{Range(start, end)}; {firings.Count} firings; {(json ? "JSON" : "CSV")}");

            string[] columns = ["fired_at", "alert", "tenant", "severity", "title", "results", "suppressed_repeats", "status", "ticket",
                "window_start", "window_end", "notifications", "first_results"];
            var rows = firings.Select(f => (IReadOnlyList<string>)
            [
                Utc(f.FiredAt), f.RuleName, f.Tenant, f.Severity.ToString(), f.Title, f.ResultCount.ToString(CultureInfo.InvariantCulture),
                f.SuppressedCount.ToString(CultureInfo.InvariantCulture), f.Status.ToString(), f.TicketNumber ?? string.Empty,
                Utc(f.WindowStart), Utc(f.WindowEnd),
                string.Join("; ", f.Actions.Select(a => $"{a.Action}: {(a.Ok ? "sent" : "failed")}{(string.IsNullOrEmpty(a.Detail) ? "" : " (" + a.Detail + ")")}")),
                string.Join("\n", f.Rows.Take(10).Select(r => string.Join(", ", f.Columns.Zip(r, (c, v) => $"{c}={v}")))),
            ]).ToList();
            return json
                ? Download(JsonRows(columns, rows), "application/json", Csv.FileName("alert-history", "json"))
                : Download(CsvRows(columns, rows), "text/csv", Csv.FileName("alert-history", "csv"));
        }).RequireAuthorization();

        // GET /api/v1/export/audit?from=-30d&to=now&actor=&action=&tenant=&text=&format=csv
        app.MapGet("/api/v1/export/audit", async (string? from, string? to, string? actor, string? action, string? tenant, string? text,
            string? format, ClaimsPrincipal user, TenantAccess access, AuditQuery query, AuditLog audit, CancellationToken ct) =>
        {
            var caller = await access.GetAsync(user, ct);
            if (caller is null)
            {
                return Results.Unauthorized();
            }
            if (!TryRange(from, to, TimeSpan.FromDays(30), out var start, out var end))
            {
                return Results.BadRequest(new { error = "The time range must be like -30d, now, or an ISO timestamp." });
            }
            IReadOnlyList<Data.Entities.AuditEntry> entries;
            try
            {
                entries = await query.ListAsync(caller, new AuditFilter(start, end, actor, action, tenant, text), 100_000, ct);
            }
            catch (AdminException ex)
            {
                return Results.Problem(ex.Message, statusCode: StatusCodes.Status403Forbidden);
            }
            var json = string.Equals(format, "json", StringComparison.OrdinalIgnoreCase);
            audit.Record(caller, AuditActions.ExportAudit, string.IsNullOrEmpty(tenant) ? null : [tenant], null,
                $"{Range(start, end)}; {entries.Count} entries; {(json ? "JSON" : "CSV")}");

            string[] columns = ["id", "at", "actor", "action", "tenants", "target", "detail", "client_ip", "hash"];
            var rows = entries.OrderBy(e => e.Id).Select(e => (IReadOnlyList<string>)
            [
                e.Id.ToString(CultureInfo.InvariantCulture), Utc(e.At), e.Actor, e.Action, string.Join(" ", e.Tenants), e.Target ?? string.Empty,
                e.Detail ?? string.Empty, e.ClientIp ?? string.Empty, e.Hash,
            ]).ToList();
            return json
                ? Download(JsonRows(columns, rows), "application/json", Csv.FileName("audit-log", "json"))
                : Download(CsvRows(columns, rows), "text/csv", Csv.FileName("audit-log", "csv"));
        }).RequireAuthorization();
    }

    private static bool TryRange(string? from, string? to, TimeSpan defaultSpan, out DateTimeOffset start, out DateTimeOffset end)
    {
        var now = DateTimeOffset.UtcNow;
        try
        {
            start = SearchService.ParseTime(from, now, now - defaultSpan);
            end = SearchService.ParseTime(to, now, now);
            return end > start;
        }
        catch (Exception ex) when (ex is FormatException or QueryParseException)
        {
            start = end = default;
            return false;
        }
    }

    private static string Utc(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static string Range(DateTimeOffset from, DateTimeOffset to) => $"{Utc(from)} to {Utc(to)}";

    private static byte[] CsvRows(IReadOnlyList<string> columns, IEnumerable<IReadOnlyList<string>> rows)
    {
        var sb = new StringBuilder(Csv.Header(columns));
        foreach (var row in rows)
        {
            sb.Append(Csv.Line(row));
        }
        return [.. Csv.Encoding.GetPreamble(), .. Csv.Encoding.GetBytes(sb.ToString())];
    }

    /// <summary>An array of objects, one per row, keyed by column name.</summary>
    private static byte[] JsonRows(IReadOnlyList<string> columns, IEnumerable<IReadOnlyList<string>> rows)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartArray();
            foreach (var row in rows)
            {
                writer.WriteStartObject();
                for (var i = 0; i < columns.Count; i++)
                {
                    writer.WriteString(columns[i], i < row.Count ? row[i] : string.Empty);
                }
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
        }
        return stream.ToArray();
    }

    private static IResult Download(byte[] content, string type, string fileName) => Results.File(content, type, fileName);
}
