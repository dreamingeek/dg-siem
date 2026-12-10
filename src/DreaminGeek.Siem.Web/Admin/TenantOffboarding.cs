using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ClickHouse.Driver;
using ClickHouse.Driver.ADO.Parameters;
using DreaminGeek.Siem.Data;
using DreaminGeek.Siem.Storage.ClickHouse;
using DreaminGeek.Siem.Web.Audit;
using DreaminGeek.Siem.Web.Export;
using DreaminGeek.Siem.Web.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace DreaminGeek.Siem.Web.Admin;

public sealed class OffboardingOptions
{
    public const string SectionName = "Offboarding";

    /// <summary>Where tenant exports are written (<c>${DGSIEM_BACKUP_DIR}/exports</c> on the host).</summary>
    public string Directory { get; set; } = "/backups/exports";
}

/// <summary>What a tenant has, before it's deleted.</summary>
/// <param name="UsersOnlyHere">Users whose only tenant this is: they'll have access to nothing afterwards.</param>
public sealed record TenantDataSummary(string Slug, string Name, long Events, long Metrics, DateTime? Oldest, DateTime? Newest, int Agents,
    int Members, IReadOnlyList<string> UsersOnlyHere, int AlertRules, int AlertFirings, int DropRules, int Packs);

public sealed record TenantExportFile(string Name, long Bytes, DateTimeOffset Created);

/// <summary>An export in progress (or just finished) for one tenant.</summary>
public sealed record TenantExportProgress(string File, long Bytes, string Step, bool Done, string? Error);

/// <summary>What a tenant deletion removed.</summary>
public sealed record TenantDeletion(string Slug, long Events, long Metrics, int Agents, int Members, int AlertRules, int AlertFirings, string? StorageWarning);

/// <summary>
/// Client offboarding: export everything a tenant has (events, metrics, alert history, the audit log about them,
/// their agents) to a zip on the server, then delete the tenant and all its data. Both are recorded in the audit log.
/// </summary>
public sealed partial class TenantOffboarding(
    IDbContextFactory<SiemDbContext> dbFactory,
    ClickHouseClient clickHouse,
    IOptions<ClickHouseOptions> clickHouseOptions,
    TenantRowPolicies policies,
    TenantAccess access,
    AuditLog audit,
    IOptions<OffboardingOptions> options,
    ILogger<TenantOffboarding> logger)
{
    private const string Denied = "Only global admins can offboard a tenant.";
    private readonly ConcurrentDictionary<string, TenantExportProgress> _exports = new(StringComparer.Ordinal);

    private string Db => clickHouseOptions.Value.Database;

    public async Task<TenantDataSummary?> SummaryAsync(UserAccess? caller, string slug, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var tenant = await db.Tenants.AsNoTracking().SingleOrDefaultAsync(t => t.Slug == slug, ct);
        if (tenant is null)
        {
            return null;
        }
        var memberIds = await db.TenantMemberships.Where(m => m.TenantId == tenant.Id).Select(m => m.UserId).ToListAsync(ct);
        var onlyHere = await db.Users
            .Where(u => memberIds.Contains(u.Id) && !u.IsGlobalAdmin && !u.Memberships.Any(m => m.TenantId != tenant.Id))
            .Select(u => u.Email ?? u.UserName ?? u.Id.ToString()).OrderBy(e => e).ToListAsync(ct);

        long events = 0, metrics = 0;
        DateTime? oldest = null, newest = null;
        var parameters = Parameters(slug);
        await using (var reader = await clickHouse.ExecuteReaderAsync(
            $"SELECT count(), min(timestamp), max(timestamp) FROM {Db}.events WHERE tenant_id = {{tenant:String}}", parameters, cancellationToken: ct))
        {
            if (await reader.ReadAsync(ct))
            {
                events = Convert.ToInt64(reader.GetValue(0), CultureInfo.InvariantCulture);
                if (events > 0)
                {
                    oldest = reader.GetDateTime(1);
                    newest = reader.GetDateTime(2);
                }
            }
        }
        metrics = Convert.ToInt64(await clickHouse.ExecuteScalarAsync(
            $"SELECT count() FROM {Db}.metrics WHERE tenant_id = {{tenant:String}}", parameters, cancellationToken: ct), CultureInfo.InvariantCulture);

        return new TenantDataSummary(tenant.Slug, tenant.Name, events, metrics, oldest, newest,
            await db.Agents.CountAsync(a => a.TenantId == tenant.Id, ct),
            memberIds.Count, onlyHere,
            await db.AlertRules.CountAsync(r => r.TenantId == tenant.Id, ct),
            await db.AlertFirings.CountAsync(f => f.TenantSlug == slug, ct),
            await db.DropRules.CountAsync(r => r.TenantId == tenant.Id, ct),
            await db.TenantPacks.CountAsync(p => p.TenantId == tenant.Id, ct));
    }

    // ------------------------------------------------------------------ export

    public TenantExportProgress? Progress(string slug) => _exports.GetValueOrDefault(slug);

    /// <summary>Starts writing the tenant's export in the background. Returns the file it'll be written to.</summary>
    public async Task<string> StartExportAsync(UserAccess? caller, string slug, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        await using (var db = await dbFactory.CreateDbContextAsync(ct))
        {
            if (!await db.Tenants.AnyAsync(t => t.Slug == slug, ct))
            {
                throw new AdminException($"No tenant '{slug}'.");
            }
        }
        if (_exports.TryGetValue(slug, out var running) && !running.Done)
        {
            throw new AdminException("An export for this tenant is already running.");
        }
        Directory.CreateDirectory(options.Value.Directory);
        var file = $"{slug}-{DateTime.UtcNow:yyyyMMdd-HHmmss}.zip";
        _exports[slug] = new TenantExportProgress(file, 0, "Starting", false, null);
        audit.Record(caller, "tenant.export", [slug], file);
        _ = Task.Run(() => ExportAsync(slug, file), CancellationToken.None);
        return file;
    }

    private async Task ExportAsync(string slug, string file)
    {
        var path = Path.Combine(options.Value.Directory, file);
        var partial = path + ".partial";
        var manifest = new List<string>();
        try
        {
            await using (var stream = new FileStream(partial, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16, useAsync: true))
            using (var zip = new ZipArchive(stream, ZipArchiveMode.Create))
            {
                Report(slug, file, "Events", stream.Position);
                manifest.Add(await WriteClickHouseAsync(zip, "events.jsonl", $"SELECT * FROM {Db}.events WHERE tenant_id = {{tenant:String}} ORDER BY timestamp FORMAT JSONEachRow", slug,
                    bytes => Report(slug, file, "Events", bytes)));
                Report(slug, file, "Metrics", stream.Position);
                manifest.Add(await WriteClickHouseAsync(zip, "metrics.jsonl", $"SELECT * FROM {Db}.metrics WHERE tenant_id = {{tenant:String}} ORDER BY timestamp FORMAT JSONEachRow", slug,
                    bytes => Report(slug, file, "Metrics", bytes)));
                Report(slug, file, "Alert history, audit log and agents", stream.Position);
                manifest.AddRange(await WriteRecordsAsync(zip, slug));
                await WriteReadmeAsync(zip, slug, manifest);
            }
            File.Move(partial, path);
            _exports[slug] = new TenantExportProgress(file, new FileInfo(path).Length, "Done", true, null);
            LogExported(logger, slug, file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ClickHouseServerException or HttpRequestException or DbUpdateException or InvalidOperationException or TaskCanceledException)
        {
            TryDelete(partial);
            _exports[slug] = new TenantExportProgress(file, 0, "Failed", true, ex.Message.Split('\n')[0]);
            LogExportFailed(logger, ex, slug);
        }
    }

    private void Report(string slug, string file, string step, long bytes) =>
        _exports[slug] = new TenantExportProgress(file, bytes, step, false, null);

    /// <summary>Streams a ClickHouse query's output into a zip entry, hashing it on the way. Returns its manifest line.</summary>
    private async Task<string> WriteClickHouseAsync(ZipArchive zip, string name, string sql, string slug, Action<long> progress)
    {
        var entry = zip.CreateEntry(name, CompressionLevel.Optimal);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long bytes = 0, lines = 0;
        var settings = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["param_tenant"] = slug,
            ["max_execution_time"] = 0,
            ["output_format_json_quote_64bit_integers"] = 0,
        };
        using var result = await clickHouse.ExecuteRawResultAsync(sql, new QueryOptions { CustomSettings = settings }, CancellationToken.None);
        await using var source = await result.ReadDecompressedStreamAsync();
        await using var target = await entry.OpenAsync();
        var buffer = new byte[1 << 16];
        int read;
        while ((read = await source.ReadAsync(buffer)) > 0)
        {
            await target.WriteAsync(buffer.AsMemory(0, read));
            hash.AppendData(buffer, 0, read);
            lines += buffer.AsSpan(0, read).Count((byte)'\n');
            bytes += read;
            if (bytes % (32 << 20) < read)
            {
                progress(bytes);
            }
        }
        return $"{name}: {lines:N0} records, {bytes:N0} bytes, SHA-256 {Convert.ToHexStringLower(hash.GetHashAndReset())}";
    }

    /// <summary>Alert history, the audit log entries about this tenant, and its agents.</summary>
    private async Task<IReadOnlyList<string>> WriteRecordsAsync(ZipArchive zip, string slug)
    {
        await using var db = await dbFactory.CreateDbContextAsync();
        var tenant = await db.Tenants.AsNoTracking().SingleAsync(t => t.Slug == slug);
        var manifest = new List<string>();

        var firings = await db.AlertFirings.AsNoTracking().Include(f => f.AlertRule).Where(f => f.TenantSlug == slug).OrderBy(f => f.FiredAt).ToListAsync();
        var csv = new StringBuilder(Csv.Header(["fired_at", "alert", "severity", "title", "results", "suppressed_repeats", "status", "ticket", "window_start", "window_end", "first_results_json"]));
        foreach (var f in firings)
        {
            csv.Append(Csv.Line([Utc(f.FiredAt), f.AlertRule.Name, f.Severity.ToString(), f.Title, f.ResultCount.ToString(CultureInfo.InvariantCulture),
                f.SuppressedCount.ToString(CultureInfo.InvariantCulture), f.Status.ToString(), f.TicketNumber, Utc(f.WindowStart), Utc(f.WindowEnd), f.SampleJson]));
        }
        manifest.Add(await WriteTextAsync(zip, "alert-history.csv", csv.ToString(), firings.Count));

        var entries = await db.AuditEntries.AsNoTracking().Where(a => a.Tenants.Contains(slug)).OrderBy(a => a.Id).ToListAsync();
        csv = new StringBuilder(Csv.Header(["id", "at", "actor", "action", "tenants", "target", "detail", "client_ip", "hash"]));
        foreach (var e in entries)
        {
            csv.Append(Csv.Line([e.Id.ToString(CultureInfo.InvariantCulture), Utc(e.At), e.Actor, e.Action, string.Join(" ", e.Tenants), e.Target, e.Detail, e.ClientIp, e.Hash]));
        }
        manifest.Add(await WriteTextAsync(zip, "audit-log.csv", csv.ToString(), entries.Count));

        var agents = await db.Agents.AsNoTracking().Where(a => a.TenantId == tenant.Id).OrderBy(a => a.Name)
            .Select(a => new { a.Name, a.Version, EnrolledAt = a.CreatedAt, a.LastSeenAt, a.RevokedAt, a.ConfigJson }).ToListAsync();
        var json = JsonSerializer.Serialize(agents.Select(a => new
        {
            a.Name, a.Version, a.EnrolledAt, a.LastSeenAt, a.RevokedAt,
            Config = JsonDocument.Parse(string.IsNullOrEmpty(a.ConfigJson) ? "{}" : a.ConfigJson).RootElement,
        }), Indented);
        manifest.Add(await WriteTextAsync(zip, "agents.json", json, agents.Count));

        // Incident cases with their whole timeline and evidence, and each as a readable report.
        var cases = await db.Cases.AsNoTracking().Where(c => c.TenantId == tenant.Id).OrderBy(c => c.Number).ToListAsync();
        var caseEntries = await db.CaseEntries.AsNoTracking().Where(e => e.Case.TenantId == tenant.Id).OrderBy(e => e.At).ThenBy(e => e.Id).ToListAsync();
        json = JsonSerializer.Serialize(cases.Select(c => new
        {
            c.Number, c.Title, Status = c.Status.ToString(), Severity = c.Severity.ToString(), c.Summary, c.Resolution, c.AwareAt,
            SensitiveInfo = c.SensitiveInfo.ToString(), NoticeRequired = c.NoticeRequired.ToString(), c.NoticeSentAt, c.OpenedBy, c.OpenedAt, c.ClosedAt,
            Timeline = caseEntries.Where(e => e.CaseId == c.Id).Select(e => new
            {
                e.At, e.Actor, Kind = e.Kind.ToString(), e.Text,
                Evidence = e.Data is null ? (JsonElement?)null : JsonDocument.Parse(e.Data).RootElement,
            }),
        }), Indented);
        manifest.Add(await WriteTextAsync(zip, "cases.json", json, cases.Count));
        foreach (var c in cases)
        {
            var detail = new Cases.CaseDetail(c.Id, c.Number, slug, tenant.Name, c.Title, c.Status, c.Severity, c.Summary, c.Resolution, c.AwareAt,
                c.SensitiveInfo, c.NoticeRequired, c.NoticeSentAt, c.OpenedBy, c.OpenedAt, c.UpdatedAt, c.ClosedAt,
                caseEntries.Where(e => e.CaseId == c.Id).Select(e => new Cases.CaseEntryView(e.Id, e.At, e.Actor, e.Kind, e.Text, Cases.CaseService.ReadEvidence(e.Data))).ToList());
            manifest.Add(await WriteTextAsync(zip, $"cases/case-{c.Number}.html", Cases.CaseReport.Html(detail, DateTimeOffset.UtcNow), 1));
        }
        return manifest;
    }

    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    private static async Task<string> WriteTextAsync(ZipArchive zip, string name, string text, int records)
    {
        var bytes = name.EndsWith(".csv", StringComparison.Ordinal) ? [.. Csv.Encoding.GetPreamble(), .. Csv.Encoding.GetBytes(text)] : Encoding.UTF8.GetBytes(text);
        var entry = zip.CreateEntry(name, CompressionLevel.Optimal);
        await using (var target = await entry.OpenAsync())
        {
            await target.WriteAsync(bytes);
        }
        return $"{name}: {records:N0} records, {bytes.Length:N0} bytes, SHA-256 {Convert.ToHexStringLower(SHA256.HashData(bytes))}";
    }

    private static async Task WriteReadmeAsync(ZipArchive zip, string slug, IEnumerable<string> manifest)
    {
        var text = $"""
            DG SIEM export of tenant '{slug}'
            Created {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC

            events.jsonl      Every stored log event, oldest first, one JSON object per line (all fields, including the original line in "raw").
            metrics.jsonl     Every stored metric sample, one JSON object per line.
            alert-history.csv Every alert that fired for this tenant (DG SIEM keeps 180 days), with its first matching results.
            audit-log.csv     DG SIEM's audit log entries involving this tenant: sign-ins, searches, exports and changes.
            agents.json       The tenant's collectors and their input settings.
            cases.json        Incident cases: their details, timeline and attached evidence. cases/ has each as a printable report.

            Files (the SHA-256 lets you check a copy hasn't changed):
            {string.Join(Environment.NewLine, manifest.Select(m => "  " + m))}
            """;
        await WriteTextAsync(zip, "README.txt", text, 0);
    }

    public async Task<IReadOnlyList<TenantExportFile>> ListExportsAsync(UserAccess? caller, string slug, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        var dir = new DirectoryInfo(options.Value.Directory);
        return dir.Exists
            ? dir.GetFiles(slug + "-*.zip").Where(f => SlugOfExport(f.Name) == slug)
                .Select(f => new TenantExportFile(f.Name, f.Length, f.CreationTimeUtc)).OrderByDescending(f => f.Created).ToList()
            : [];
    }

    /// <summary>The path of an export, for downloading. Null unless it's one of ours.</summary>
    public async Task<string?> ExportPathAsync(UserAccess? caller, string file, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        if (!ExportName().IsMatch(file))
        {
            return null;
        }
        var path = Path.Combine(options.Value.Directory, file);
        if (!File.Exists(path))
        {
            return null;
        }
        audit.Record(caller, "tenant.export-download", [file[..file.LastIndexOf('-', file.LastIndexOf('-') - 1)]], file);
        return path;
    }

    public async Task DeleteExportAsync(UserAccess? caller, string file, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        if (ExportName().IsMatch(file))
        {
            File.Delete(Path.Combine(options.Value.Directory, file));
            audit.Record(caller, "tenant.export-delete", [SlugOfExport(file)!], file);
        }
    }

    /// <summary>The tenant an export file belongs to (<c>slug-yyyyMMdd-HHmmss.zip</c>), or null if it isn't an export's name.</summary>
    internal static string? SlugOfExport(string file)
    {
        var m = ExportName().Match(file);
        return m.Success ? m.Groups[1].Value : null;
    }

    [GeneratedRegex("^([a-z0-9][a-z0-9-]{0,31})-[0-9]{8}-[0-9]{6}\\.zip$")]
    private static partial Regex ExportName();

    // ------------------------------------------------------------------ delete

    /// <summary>
    /// Deletes the tenant: its stored events and metrics (ClickHouse rewrites the affected parts in the background),
    /// its agents (which can't send again), memberships, alerts and their history, drop rules and packs, then the
    /// tenant itself. Users and the audit log are kept. <paramref name="confirm"/> must be the tenant's ID.
    /// </summary>
    public async Task<TenantDeletion> DeleteTenantAsync(UserAccess? caller, string slug, string confirm, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        if (!string.Equals(slug, (confirm ?? string.Empty).Trim(), StringComparison.Ordinal))
        {
            throw new AdminException($"Type the tenant ID ({slug}) to confirm.");
        }
        if (_exports.TryGetValue(slug, out var running) && !running.Done)
        {
            throw new AdminException("Wait for the export to finish first.");
        }
        var summary = await SummaryAsync(caller, slug, ct) ?? throw new AdminException($"No tenant '{slug}'.");

        // Stored data first: if this fails, nothing else has changed and it can simply be tried again.
        var parameters = Parameters(slug);
        foreach (var table in new[] { "events", "metrics", "source_activity" })
        {
            await clickHouse.ExecuteNonQueryAsync($"ALTER TABLE {Db}.{table} DELETE WHERE tenant_id = {{tenant:String}}", parameters, cancellationToken: ct);
        }

        List<Guid> members;
        await using (var db = await dbFactory.CreateDbContextAsync(ct))
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            var tenant = await db.Tenants.SingleAsync(t => t.Slug == slug, ct);
            members = await db.TenantMemberships.Where(m => m.TenantId == tenant.Id).Select(m => m.UserId).ToListAsync(ct);
            await db.AlertFirings.Where(f => f.TenantSlug == slug || f.AlertRule.TenantId == tenant.Id).ExecuteDeleteAsync(ct);
            await db.EnrollmentTokens.Where(t => t.TenantId == tenant.Id).ExecuteDeleteAsync(ct);
            // Agents, memberships, alert rules, drop rules and packs go with the tenant (cascading foreign keys).
            await db.Agents.Where(a => a.TenantId == tenant.Id).ExecuteDeleteAsync(ct);
            await db.TenantMemberships.Where(m => m.TenantId == tenant.Id).ExecuteDeleteAsync(ct);
            await db.Tenants.Where(t => t.Id == tenant.Id).ExecuteDeleteAsync(ct);
            await tx.CommitAsync(ct);
        }
        foreach (var id in members)
        {
            access.Forget(id);
        }

        string? warning = null;
        try
        {
            await policies.RemoveTenantAsync(slug, ct);
        }
        catch (ClickHouseServerException ex)
        {
            warning = $"The tenant's ClickHouse role couldn't be removed ({ex.Message.Split('\n')[0]}); it no longer matches any data.";
        }

        audit.Record(caller, "tenant.delete", [slug], summary.Name,
            $"{summary.Events:N0} events, {summary.Metrics:N0} metric samples, {summary.Agents} agents, {summary.Members} memberships, " +
            $"{summary.AlertRules} alert rules, {summary.AlertFirings} alert firings, {summary.DropRules} drop rules, {summary.Packs} packs");
        LogDeleted(logger, slug, summary.Events);
        return new TenantDeletion(slug, summary.Events, summary.Metrics, summary.Agents, summary.Members, summary.AlertRules, summary.AlertFirings, warning);
    }

    /// <summary>Events still waiting to be removed by ClickHouse's background delete for this tenant (0 when done).</summary>
    public async Task<long> PendingDeleteAsync(UserAccess? caller, string slug, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        return Convert.ToInt64(await clickHouse.ExecuteScalarAsync(
            $"SELECT count() FROM {Db}.events WHERE tenant_id = {{tenant:String}} SETTINGS apply_mutations_on_fly = 0", Parameters(slug), cancellationToken: ct),
            CultureInfo.InvariantCulture);
    }

    private static ClickHouseParameterCollection Parameters(string slug) =>
        [new ClickHouseDbParameter { ParameterName = "tenant", Value = slug, ClickHouseType = "String" }];

    private static string Utc(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
            // Left for the admin to remove.
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Exported tenant {Tenant} to {File}")]
    private static partial void LogExported(ILogger logger, string tenant, string file);

    [LoggerMessage(Level = LogLevel.Error, Message = "Export of tenant {Tenant} failed")]
    private static partial void LogExportFailed(ILogger logger, Exception exception, string tenant);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Deleted tenant {Tenant} and its data ({Events} events)")]
    private static partial void LogDeleted(ILogger logger, string tenant, long events);
}
