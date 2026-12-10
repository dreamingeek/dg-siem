using DreaminGeek.Siem.Data;
using DreaminGeek.Siem.Data.Entities;
using DreaminGeek.Siem.Web.Security;
using Microsoft.EntityFrameworkCore;

namespace DreaminGeek.Siem.Web.Audit;

/// <summary>What to show from the audit log. Empty strings match everything.</summary>
public sealed record AuditFilter(DateTimeOffset From, DateTimeOffset To, string? Actor = null, string? Action = null, string? Tenant = null, string? Text = null);

/// <summary>The result of re-checking the hash chain.</summary>
/// <param name="FirstBrokenId">The first entry whose hash doesn't match (edited, or one before it removed); null if intact.</param>
public sealed record AuditCheck(long Entries, long? FirstBrokenId, DateTimeOffset? FirstBrokenAt);

/// <summary>Reads the audit log for global admins: the viewer, the export and the integrity check.</summary>
public sealed class AuditQuery(IDbContextFactory<SiemDbContext> dbFactory, TenantAccess access)
{
    public async Task<IReadOnlyList<AuditEntry>> ListAsync(UserAccess? caller, AuditFilter filter, int limit, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, "Only global admins can see the audit log.", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await Apply(db, filter).OrderByDescending(a => a.Id).Take(Math.Clamp(limit, 1, 100_000)).ToListAsync(ct);
    }

    /// <summary>The distinct actions recorded so far, for the filter.</summary>
    public async Task<IReadOnlyList<string>> ActionsAsync(UserAccess? caller, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, "Only global admins can see the audit log.", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.AuditEntries.AsNoTracking().Select(a => a.Action).Distinct().OrderBy(a => a).ToListAsync(ct);
    }

    private static IQueryable<AuditEntry> Apply(SiemDbContext db, AuditFilter f)
    {
        var q = db.AuditEntries.AsNoTracking().Where(a => a.At >= f.From && a.At < f.To);
        if (!string.IsNullOrWhiteSpace(f.Actor))
        {
            var actor = "%" + Escape(f.Actor.Trim()) + "%";
            q = q.Where(a => EF.Functions.ILike(a.Actor, actor, "\\"));
        }
        if (!string.IsNullOrWhiteSpace(f.Action))
        {
            q = q.Where(a => a.Action == f.Action);
        }
        if (!string.IsNullOrWhiteSpace(f.Tenant))
        {
            var tenant = f.Tenant.Trim();
            q = q.Where(a => a.Tenants.Contains(tenant));
        }
        if (!string.IsNullOrWhiteSpace(f.Text))
        {
            var text = "%" + Escape(f.Text.Trim()) + "%";
            q = q.Where(a => EF.Functions.ILike(a.Target ?? "", text, "\\") || EF.Functions.ILike(a.Detail ?? "", text, "\\")
                             || EF.Functions.ILike(a.ClientIp ?? "", text, "\\"));
        }
        return q;
    }

    private static string Escape(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("%", "\\%", StringComparison.Ordinal).Replace("_", "\\_", StringComparison.Ordinal);

    /// <summary>Recomputes every entry's hash from the start; reports the first that doesn't match.</summary>
    public async Task<AuditCheck> VerifyAsync(UserAccess? caller, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, "Only global admins can check the audit log.", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var previous = string.Empty;
        long count = 0, after = 0;
        while (true)
        {
            var page = await db.AuditEntries.AsNoTracking().Where(a => a.Id > after).OrderBy(a => a.Id).Take(5000).ToListAsync(ct);
            if (page.Count == 0)
            {
                return new AuditCheck(count, null, null);
            }
            foreach (var entry in page)
            {
                if (AuditLog.ComputeHash(previous, entry) != entry.Hash)
                {
                    return new AuditCheck(count, entry.Id, entry.At);
                }
                previous = entry.Hash;
                count++;
                after = entry.Id;
            }
        }
    }
}
