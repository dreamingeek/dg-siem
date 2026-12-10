using System.Globalization;
using System.Text.Json;
using DreaminGeek.Siem.Data;
using DreaminGeek.Siem.Data.Entities;
using DreaminGeek.Siem.Web.Admin;
using DreaminGeek.Siem.Web.Alerts;
using DreaminGeek.Siem.Web.Audit;
using DreaminGeek.Siem.Web.Search;
using DreaminGeek.Siem.Web.Security;
using Microsoft.EntityFrameworkCore;

namespace DreaminGeek.Siem.Web.Cases;

/// <summary>Results kept with a case: the columns, up to <see cref="CaseService.SnapshotRows"/> rows, and how many there were.</summary>
public sealed record CaseTable(IReadOnlyList<string> Columns, IReadOnlyList<IReadOnlyList<string>> Rows, long Total, bool More);

/// <summary>The evidence an entry carries, as JSON in <see cref="CaseEntry.Data"/>. Only the part for its kind is set.</summary>
public sealed record CaseEvidence
{
    public string? Query { get; init; }
    public DateTimeOffset? From { get; init; }
    public DateTimeOffset? To { get; init; }
    public CaseTable? Results { get; init; }
    public Guid? FiringId { get; init; }
    public string? Rule { get; init; }
    public AlertSeverity? Severity { get; init; }
    public DateTimeOffset? FiredAt { get; init; }
    public Guid? EventId { get; init; }
    public DateTime? EventTime { get; init; }
    public string? Host { get; init; }
    public IReadOnlyList<IReadOnlyList<string>>? Fields { get; init; }
    public string? Raw { get; init; }
}

public sealed record CaseRow(int Number, string Tenant, string TenantName, string Title, CaseStatus Status, AlertSeverity Severity, DateTimeOffset OpenedAt,
    DateTimeOffset UpdatedAt, DateTimeOffset AwareAt, CaseAnswer NoticeRequired, DateTimeOffset? NoticeSentAt, int Entries)
{
    /// <summary>When notice is due if it may be required and hasn't gone out: 30 days after becoming aware (Reg S-P).</summary>
    public DateTimeOffset? NoticeDue => NoticeRequired != CaseAnswer.No && NoticeSentAt is null && Status != CaseStatus.Closed ? AwareAt + CaseService.NoticeWindow : null;
}

public sealed record CaseEntryView(long Id, DateTimeOffset At, string Actor, CaseEntryKind Kind, string Text, CaseEvidence? Evidence);

public sealed record CaseDetail(Guid Id, int Number, string Tenant, string TenantName, string Title, CaseStatus Status, AlertSeverity Severity, string? Summary,
    string? Resolution, DateTimeOffset AwareAt, CaseAnswer SensitiveInfo, CaseAnswer NoticeRequired, DateTimeOffset? NoticeSentAt, string OpenedBy,
    DateTimeOffset OpenedAt, DateTimeOffset UpdatedAt, DateTimeOffset? ClosedAt, IReadOnlyList<CaseEntryView> Entries)
{
    public DateTimeOffset? NoticeDue => NoticeRequired != CaseAnswer.No && NoticeSentAt is null && Status != CaseStatus.Closed ? AwareAt + CaseService.NoticeWindow : null;
}

/// <summary>The fields of a case that can be edited. Each change is written to the timeline.</summary>
public sealed record CaseUpdate(string Title, CaseStatus Status, AlertSeverity Severity, string? Summary, string? Resolution, DateTimeOffset AwareAt,
    CaseAnswer SensitiveInfo, CaseAnswer NoticeRequired, DateTimeOffset? NoticeSentAt);

/// <summary>An open case to add evidence to, for the "Add to case" pickers.</summary>
public sealed record CaseChoice(int Number, string Tenant, string Title);

/// <summary>
/// Incident cases: open one, edit it, add notes, attach alerts, searches (with a snapshot of their results) and events,
/// and produce a report. Global admins only; everything is also in the audit log.
/// </summary>
public sealed class CaseService(
    IDbContextFactory<SiemDbContext> dbFactory,
    TenantAccess access,
    AlertAdminService alerts,
    SearchService search,
    AuditLog audit)
{
    private const string Denied = "Only global admins can work with incident cases.";

    /// <summary>Rows of search or alert results kept with a case.</summary>
    public const int SnapshotRows = 200;

    /// <summary>Regulation S-P: notify affected individuals as soon as practicable, no later than 30 days after becoming aware.</summary>
    public static readonly TimeSpan NoticeWindow = TimeSpan.FromDays(30);

    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
        Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() },
    };

    public async Task<IReadOnlyList<CaseRow>> ListAsync(UserAccess? caller, bool includeClosed, string? tenant, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.Cases.AsNoTracking();
        if (!includeClosed)
        {
            q = q.Where(c => c.Status != CaseStatus.Closed);
        }
        if (!string.IsNullOrEmpty(tenant))
        {
            q = q.Where(c => c.Tenant.Slug == tenant);
        }
        return await q.OrderByDescending(c => c.Number)
            .Select(c => new CaseRow(c.Number, c.Tenant.Slug, c.Tenant.Name, c.Title, c.Status, c.Severity, c.OpenedAt, c.UpdatedAt, c.AwareAt,
                c.NoticeRequired, c.NoticeSentAt, c.Entries.Count))
            .Take(500).ToListAsync(ct);
    }

    public async Task<IReadOnlyList<CaseChoice>> OpenCasesAsync(UserAccess? caller, string? tenant, CancellationToken ct) =>
        (await ListAsync(caller, includeClosed: false, tenant, ct)).Select(c => new CaseChoice(c.Number, c.Tenant, c.Title)).ToList();

    public async Task<CaseDetail?> GetAsync(UserAccess? caller, int number, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var c = await db.Cases.AsNoTracking().Include(x => x.Tenant).SingleOrDefaultAsync(x => x.Number == number, ct);
        if (c is null)
        {
            return null;
        }
        var entries = await db.CaseEntries.AsNoTracking().Where(e => e.CaseId == c.Id).OrderBy(e => e.At).ThenBy(e => e.Id).ToListAsync(ct);
        return new CaseDetail(c.Id, c.Number, c.Tenant.Slug, c.Tenant.Name, c.Title, c.Status, c.Severity, c.Summary, c.Resolution, c.AwareAt, c.SensitiveInfo,
            c.NoticeRequired, c.NoticeSentAt, c.OpenedBy, c.OpenedAt, c.UpdatedAt, c.ClosedAt,
            entries.Select(e => new CaseEntryView(e.Id, e.At, e.Actor, e.Kind, e.Text, ReadEvidence(e.Data))).ToList());
    }

    /// <summary>Opens a case and returns its number.</summary>
    public async Task<int> CreateAsync(UserAccess? caller, string tenant, string title, AlertSeverity severity, string? summary, DateTimeOffset? awareAt,
        CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        title = (title ?? string.Empty).Trim();
        if (title.Length == 0)
        {
            throw new AdminException("Give the case a title.");
        }
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var t = await db.Tenants.SingleOrDefaultAsync(x => x.Slug == tenant, ct) ?? throw new AdminException("Choose the client (tenant) the case is about.");
        var actor = await ActorAsync(db, caller, ct);
        var now = DateTimeOffset.UtcNow;
        var c = new IncidentCase
        {
            Id = Guid.NewGuid(),
            TenantId = t.Id,
            Title = Clip(title, 300),
            Severity = severity,
            Summary = Blank(summary),
            AwareAt = awareAt ?? now,
            OpenedBy = actor,
            OpenedAt = now,
            UpdatedAt = now,
        };
        c.Entries.Add(new CaseEntry { Actor = actor, At = now, Kind = CaseEntryKind.Change, Text = $"Opened the case ({severity} severity)." });
        db.Cases.Add(c);
        await db.SaveChangesAsync(ct);
        audit.Record(caller, "case.create", [t.Slug], $"Case {c.Number}", c.Title);
        return c.Number;
    }

    public async Task UpdateAsync(UserAccess? caller, int number, CaseUpdate update, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(update);
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        if (string.IsNullOrWhiteSpace(update.Title))
        {
            throw new AdminException("Give the case a title.");
        }
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var c = await db.Cases.Include(x => x.Tenant).SingleOrDefaultAsync(x => x.Number == number, ct) ?? throw new AdminException("That case doesn't exist.");
        var actor = await ActorAsync(db, caller, ct);
        var changes = new List<string>();
        void Change<T>(string name, T before, T after, Action<T> set, Func<T, string>? show = null)
        {
            if (!EqualityComparer<T>.Default.Equals(before, after))
            {
                show ??= v => v?.ToString() ?? "(none)";
                changes.Add($"{name}: {show(before)} → {show(after)}");
                set(after);
            }
        }
        Change("Title", c.Title, Clip(update.Title.Trim(), 300), v => c.Title = v);
        Change("Status", c.Status, update.Status, v => c.Status = v);
        Change("Severity", c.Severity, update.Severity, v => c.Severity = v);
        // The form edits to the minute: a time within the same minute is unchanged.
        Change("Became aware", Minute(c.AwareAt), Minute(update.AwareAt), v => c.AwareAt = v, Time);
        Change("Customer information involved", c.SensitiveInfo, update.SensitiveInfo, v => c.SensitiveInfo = v);
        Change("Notice required", c.NoticeRequired, update.NoticeRequired, v => c.NoticeRequired = v);
        Change("Notice sent", c.NoticeSentAt is { } wasSent ? Minute(wasSent) : (DateTimeOffset?)null, update.NoticeSentAt is { } nowSent ? Minute(nowSent) : null,
            v => c.NoticeSentAt = v, v => v is null ? "(none)" : Time(v.Value));
        // Long text: say it changed and keep the new text in the entry.
        var summary = Blank(update.Summary);
        if (summary != c.Summary)
        {
            changes.Add(summary is null ? "Summary cleared" : "Summary: " + summary);
            c.Summary = summary;
        }
        var resolution = Blank(update.Resolution);
        if (resolution != c.Resolution)
        {
            changes.Add(resolution is null ? "Resolution cleared" : "Resolution: " + resolution);
            c.Resolution = resolution;
        }
        if (changes.Count == 0)
        {
            return;
        }
        var now = DateTimeOffset.UtcNow;
        c.ClosedAt = c.Status == CaseStatus.Closed ? c.ClosedAt ?? now : null;
        c.UpdatedAt = now;
        foreach (var text in changes)
        {
            db.CaseEntries.Add(new CaseEntry { CaseId = c.Id, Actor = actor, At = now, Kind = CaseEntryKind.Change, Text = Clip(text, 20000) });
        }
        await db.SaveChangesAsync(ct);
        audit.Record(caller, "case.update", [c.Tenant.Slug], $"Case {c.Number}", Clip(string.Join("; ", changes), 1000));
    }

    public async Task AddNoteAsync(UserAccess? caller, int number, string note, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        note = (note ?? string.Empty).Trim();
        if (note.Length == 0)
        {
            return;
        }
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var c = await db.Cases.Include(x => x.Tenant).SingleOrDefaultAsync(x => x.Number == number, ct) ?? throw new AdminException("That case doesn't exist.");
        await AddEntryAsync(db, caller, c, CaseEntryKind.Note, Clip(note, 20000), null, ct);
        audit.Record(caller, "case.note", [c.Tenant.Slug], $"Case {c.Number}", Clip(note, 500));
    }

    /// <summary>Attaches an alert firing, with the results it carried.</summary>
    public async Task AttachAlertAsync(UserAccess? caller, int number, Guid firingId, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        var history = await alerts.HistoryAsync(caller!, null, firingId, 1, ct);
        var f = history.Count > 0 ? history[0] : throw new AdminException("That alert is no longer in the history.");
        var evidence = new CaseEvidence
        {
            FiringId = f.Id,
            Rule = f.RuleName,
            Severity = f.Severity,
            FiredAt = f.FiredAt,
            Query = f.RuleQuery,
            From = f.WindowStart,
            To = f.WindowEnd,
            Results = new CaseTable(f.Columns, f.Rows.Take(SnapshotRows).ToList(), f.ResultCount, f.ResultCount > f.Rows.Count),
        };
        await AttachAsync(caller, number, f.Tenant, CaseEntryKind.Alert, $"Alert: {f.Title}", evidence, ct);
    }

    /// <summary>Attaches a search: runs it again for the case's tenant only and keeps the first <see cref="SnapshotRows"/> rows.</summary>
    public async Task AttachSearchAsync(UserAccess? caller, int number, string query, DateTimeOffset from, DateTimeOffset to, string? note, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        var tenant = await TenantOfAsync(number, ct);
        var response = await search.RunAsync(query, from, to, [tenant], ct);
        if (response.Error is { } error || response.Result is null)
        {
            throw new AdminException("The search didn't run: " + (response.Error ?? "no result"));
        }
        var r = response.Result;
        var rows = r.Rows.Take(SnapshotRows).Select(row => (IReadOnlyList<string>)row.Select(Cell).ToList()).ToList();
        var evidence = new CaseEvidence
        {
            Query = query,
            From = from,
            To = to,
            Results = new CaseTable(r.Columns, rows, r.Rows.Count, r.Truncated || r.Rows.Count > rows.Count),
        };
        var title = string.IsNullOrWhiteSpace(note) ? $"Search: {Clip(query, 200)}" : Clip(note.Trim(), 300);
        await AttachAsync(caller, number, tenant, CaseEntryKind.Search, title, evidence, ct);
    }

    /// <summary>Attaches one event (as the search page loaded it, for the caller's tenants).</summary>
    public async Task AttachEventAsync(UserAccess? caller, int number, EventDetail e, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(e);
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        var evidence = new CaseEvidence
        {
            EventId = e.Id,
            EventTime = e.Timestamp,
            Host = e.HostName,
            Fields = e.Fields.Select(f => (IReadOnlyList<string>)[f.Field, f.Value]).ToList(),
            Raw = e.Raw,
        };
        var message = e.Fields.FirstOrDefault(f => f.Field == "message").Value;
        await AttachAsync(caller, number, e.Tenant, CaseEntryKind.Event,
            $"Event: {e.HostName} at {e.Timestamp.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)} UTC" + (string.IsNullOrEmpty(message) ? "" : $": {Clip(message, 200)}"),
            evidence, ct);
    }

    /// <summary>Records that the report was produced, and returns the case for it.</summary>
    public async Task<CaseDetail?> ReportAsync(UserAccess? caller, int number, CancellationToken ct)
    {
        var c = await GetAsync(caller, number, ct);
        if (c is not null)
        {
            audit.Record(caller, "case.report", [c.Tenant], $"Case {c.Number}", c.Title);
        }
        return c;
    }

    private async Task AttachAsync(UserAccess? caller, int number, string tenant, CaseEntryKind kind, string text, CaseEvidence evidence, CancellationToken ct)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var c = await db.Cases.Include(x => x.Tenant).SingleOrDefaultAsync(x => x.Number == number, ct) ?? throw new AdminException("That case doesn't exist.");
        if (c.Tenant.Slug != tenant)
        {
            throw new AdminException($"Case {c.Number} is about {c.Tenant.Slug}; this is from {tenant}.");
        }
        await AddEntryAsync(db, caller, c, kind, Clip(text, 2000), JsonSerializer.Serialize(evidence, Json), ct);
        audit.Record(caller, "case.attach", [c.Tenant.Slug], $"Case {c.Number}", Clip(text, 500));
    }

    private static async Task AddEntryAsync(SiemDbContext db, UserAccess? caller, IncidentCase c, CaseEntryKind kind, string text, string? data, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        db.CaseEntries.Add(new CaseEntry { CaseId = c.Id, Actor = await ActorAsync(db, caller, ct), At = now, Kind = kind, Text = text, Data = data });
        c.UpdatedAt = now;
        await db.SaveChangesAsync(ct);
    }

    private async Task<string> TenantOfAsync(int number, CancellationToken ct)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.Cases.Where(c => c.Number == number).Select(c => c.Tenant.Slug).SingleOrDefaultAsync(ct)
            ?? throw new AdminException("That case doesn't exist.");
    }

    private static async Task<string> ActorAsync(SiemDbContext db, UserAccess? caller, CancellationToken ct)
    {
        if (caller is null || caller.IsShell)
        {
            return "cli";
        }
        return await db.Users.Where(u => u.Id == caller.UserId).Select(u => u.Email).SingleOrDefaultAsync(ct) ?? caller.UserId.ToString();
    }

    internal static CaseEvidence? ReadEvidence(string? json)
    {
        if (string.IsNullOrEmpty(json))
        {
            return null;
        }
        try
        {
            return JsonSerializer.Deserialize<CaseEvidence>(json, Json);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string Cell(object? v) => v switch
    {
        null => string.Empty,
        DateTime d => d.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture),
        DateTimeOffset d => d.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture),
        IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
        _ => v.ToString() ?? string.Empty,
    };

    internal static DateTimeOffset Minute(DateTimeOffset t)
    {
        var u = t.UtcDateTime;
        return new DateTimeOffset(u.Year, u.Month, u.Day, u.Hour, u.Minute, 0, TimeSpan.Zero);
    }

    internal static string Time(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";

    private static string? Blank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    private static string Clip(string s, int max) => s.Length <= max ? s : s[..max];
}
