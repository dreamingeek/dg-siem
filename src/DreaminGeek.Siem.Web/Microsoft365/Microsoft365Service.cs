using System.Text.RegularExpressions;
using DreaminGeek.Siem.Data;
using DreaminGeek.Siem.Data.Entities;
using DreaminGeek.Siem.Web.Admin;
using DreaminGeek.Siem.Web.Audit;
using DreaminGeek.Siem.Web.Security;
using Microsoft.EntityFrameworkCore;

namespace DreaminGeek.Siem.Web.Microsoft365;

/// <summary>A connection as the page shows it (never the secret).</summary>
public sealed record Microsoft365Row(Guid Id, string TenantSlug, string TenantName, string DirectoryId, string? Name, string Cloud, string ClientId,
    DateOnly? SecretExpires, IReadOnlyList<string> ContentTypes, bool Enabled, DateTimeOffset? LastPollAt, DateTimeOffset? LastSuccessAt,
    string? LastError, long EventsCollected, DateTimeOffset CreatedAt);

/// <summary>What the form sends. A null or empty secret keeps the saved one.</summary>
public sealed record Microsoft365Form(Guid? Id, string TenantSlug, string DirectoryId, string? Name, string Cloud, string ClientId, string? ClientSecret,
    DateOnly? SecretExpires, IReadOnlyList<string> ContentTypes, bool Enabled);

/// <summary>Adding, changing, testing and removing Microsoft 365 connections. Global admins only; every change is audited.</summary>
public sealed partial class Microsoft365Service(
    IDbContextFactory<SiemDbContext> dbFactory,
    Microsoft365Collector collector,
    TenantAccess access,
    AuditLog audit)
{
    private const string Denied = "Only global admins can manage Microsoft 365 connections.";

    /// <summary>Show a reminder this long before the client secret expires.</summary>
    public static readonly TimeSpan SecretWarning = TimeSpan.FromDays(30);

    public async Task<IReadOnlyList<Microsoft365Row>> ListAsync(UserAccess? caller, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var rows = await db.Microsoft365Connections.AsNoTracking().Include(c => c.Tenant).ToListAsync(ct);
        return rows.OrderBy(c => c.Tenant.Slug, StringComparer.Ordinal).ThenBy(c => c.Name ?? c.DirectoryId, StringComparer.OrdinalIgnoreCase)
            .Select(c => new Microsoft365Row(c.Id, c.Tenant.Slug, c.Tenant.Name, c.DirectoryId, c.Name, c.Cloud, c.ClientId, c.SecretExpires,
                c.ContentTypes, c.Enabled, c.LastPollAt, c.LastSuccessAt, c.LastError, c.EventsCollected, c.CreatedAt))
            .ToList();
    }

    public async Task<Guid> SaveAsync(UserAccess? caller, Microsoft365Form form, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(form);
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        var (directoryId, clientId) = Validate(form);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var tenant = await db.Tenants.SingleOrDefaultAsync(t => t.Slug == form.TenantSlug, ct)
            ?? throw new AdminException("Choose a tenant.");
        Microsoft365Connection c;
        if (form.Id is { } id)
        {
            c = await db.Microsoft365Connections.SingleOrDefaultAsync(x => x.Id == id, ct) ?? throw new AdminException("That connection no longer exists.");
            if (c.TenantId != tenant.Id || c.DirectoryId != directoryId)
            {
                c.Cursors = null; // A different organization or tenant starts from scratch.
            }
            c.TenantId = tenant.Id;
            c.DirectoryId = directoryId;
            c.ClientId = clientId;
            if (!string.IsNullOrWhiteSpace(form.ClientSecret))
            {
                c.ClientSecret = collector.Protect(form.ClientSecret.Trim());
            }
        }
        else
        {
            if (string.IsNullOrWhiteSpace(form.ClientSecret))
            {
                throw new AdminException("Enter the client secret.");
            }
            c = new Microsoft365Connection
            {
                Id = Guid.NewGuid(),
                TenantId = tenant.Id,
                DirectoryId = directoryId,
                ClientId = clientId,
                ClientSecret = collector.Protect(form.ClientSecret.Trim()),
            };
            db.Microsoft365Connections.Add(c);
        }
        if (await db.Microsoft365Connections.AnyAsync(x => x.Id != c.Id && x.TenantId == tenant.Id && x.DirectoryId == directoryId, ct))
        {
            throw new AdminException($"{tenant.Slug} already has a connection to that organization.");
        }
        c.Name = string.IsNullOrWhiteSpace(form.Name) ? null : form.Name.Trim();
        c.Cloud = Microsoft365Catalog.Clouds.Any(x => x.Id == form.Cloud) ? form.Cloud : "Commercial";
        c.SecretExpires = form.SecretExpires;
        c.ContentTypes = form.ContentTypes.Where(t => Microsoft365Catalog.ContentTypes.Any(x => x.Id == t)).Distinct().ToList();
        c.Enabled = form.Enabled;
        c.LastError = null;
        await db.SaveChangesAsync(ct);
        audit.Record(caller, form.Id is null ? "m365.add" : "m365.update", [tenant.Slug], c.Name ?? directoryId,
            $"directory {directoryId}, app {clientId}, {string.Join(", ", c.ContentTypes)}{(c.Enabled ? "" : ", paused")}"
            + (string.IsNullOrWhiteSpace(form.ClientSecret) ? "" : ", new client secret"));
        if (c.Enabled)
        {
            collector.Request(c.Id);
        }
        return c.Id;
    }

    /// <summary>Signs in with the form's details (or the saved secret) and reads the subscriptions. Returns what it found.</summary>
    public async Task<string> TestAsync(UserAccess? caller, Microsoft365Form form, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(form);
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        var (directoryId, clientId) = Validate(form);
        var secret = form.ClientSecret?.Trim();
        if (string.IsNullOrEmpty(secret) && form.Id is { } id)
        {
            await using var db = await dbFactory.CreateDbContextAsync(ct);
            var stored = await db.Microsoft365Connections.AsNoTracking().Where(x => x.Id == id).Select(x => x.ClientSecret).SingleOrDefaultAsync(ct);
            secret = stored is null ? null : collector.Unprotect(stored);
        }
        if (string.IsNullOrEmpty(secret))
        {
            throw new AdminException("Enter the client secret.");
        }
        var subscriptions = await collector.TestAsync(form.Cloud, directoryId, clientId, secret, ct);
        audit.Record(caller, "m365.test", [form.TenantSlug], form.Name ?? directoryId, $"directory {directoryId}, app {clientId}");
        var on = subscriptions.Where(s => s.Value).Select(s => s.Key).OrderBy(s => s, StringComparer.Ordinal).ToList();
        return on.Count == 0
            ? "Signed in and read the audit feed. No subscriptions yet: DG SIEM starts them when it first collects, and content follows within 12 hours."
            : $"Signed in and read the audit feed. Subscriptions on: {string.Join(", ", on)}.";
    }

    public async Task RemoveAsync(UserAccess? caller, Guid id, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var c = await db.Microsoft365Connections.Include(x => x.Tenant).SingleOrDefaultAsync(x => x.Id == id, ct);
        if (c is null)
        {
            return;
        }
        db.Microsoft365Connections.Remove(c);
        await db.SaveChangesAsync(ct);
        audit.Record(caller, "m365.remove", [c.Tenant.Slug], c.Name ?? c.DirectoryId, $"directory {c.DirectoryId}; collected events are kept");
    }

    public async Task CollectNowAsync(UserAccess? caller, Guid id, CancellationToken ct)
    {
        await access.RequireGlobalAdminAsync(caller, Denied, ct);
        await using (var db = await dbFactory.CreateDbContextAsync(ct))
        {
            var c = await db.Microsoft365Connections.AsNoTracking().Include(x => x.Tenant).SingleOrDefaultAsync(x => x.Id == id, ct);
            if (c is null)
            {
                return;
            }
            audit.Record(caller, "m365.collect", [c.Tenant.Slug], c.Name ?? c.DirectoryId);
        }
        await collector.CollectAsync(id, ct);
    }

    private static (string DirectoryId, string ClientId) Validate(Microsoft365Form form)
    {
        var directoryId = form.DirectoryId.Trim();
        var clientId = form.ClientId.Trim();
        if (!Guid.TryParse(directoryId, out var d))
        {
            throw new AdminException(DomainName().IsMatch(directoryId)
                ? "Enter the directory (tenant) ID, a GUID from Entra ID → Overview, rather than the domain."
                : "The directory (tenant) ID is a GUID, from Entra ID → Overview.");
        }
        if (!Guid.TryParse(clientId, out var a))
        {
            throw new AdminException("The application (client) ID is a GUID, from the app registration's Overview.");
        }
        if (form.ContentTypes.Count == 0)
        {
            throw new AdminException("Choose at least one kind of activity to collect.");
        }
        return (d.ToString(), a.ToString());
    }

    [GeneratedRegex(@"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")]
    private static partial Regex DomainName();
}
