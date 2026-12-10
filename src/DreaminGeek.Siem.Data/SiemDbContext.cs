using DreaminGeek.Siem.Data.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace DreaminGeek.Siem.Data;

/// <summary>Metadata store (PostgreSQL). Event data lives in ClickHouse, never here.</summary>
public sealed class SiemDbContext(DbContextOptions<SiemDbContext> options)
    : IdentityDbContext<SiemUser, IdentityRole<Guid>, Guid>(options)
{
    public DbSet<Tenant> Tenants => Set<Tenant>();
    public DbSet<TenantMembership> TenantMemberships => Set<TenantMembership>();
    public DbSet<CollectorAgent> Agents => Set<CollectorAgent>();
    public DbSet<EnrollmentToken> EnrollmentTokens => Set<EnrollmentToken>();
    public DbSet<SavedSearch> SavedSearches => Set<SavedSearch>();
    public DbSet<Dashboard> Dashboards => Set<Dashboard>();
    public DbSet<AlertRule> AlertRules => Set<AlertRule>();
    public DbSet<AlertFiring> AlertFirings => Set<AlertFiring>();
    public DbSet<AppSetting> AppSettings => Set<AppSetting>();
    public DbSet<DropRuleEntity> DropRules => Set<DropRuleEntity>();
    public DbSet<InstalledPack> InstalledPacks => Set<InstalledPack>();
    public DbSet<TenantPack> TenantPacks => Set<TenantPack>();
    public DbSet<AuditEntry> AuditEntries => Set<AuditEntry>();
    public DbSet<Microsoft365Connection> Microsoft365Connections => Set<Microsoft365Connection>();
    public DbSet<IncidentCase> Cases => Set<IncidentCase>();
    public DbSet<CaseEntry> CaseEntries => Set<CaseEntry>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        base.OnModelCreating(builder);

        builder.Entity<Tenant>(e =>
        {
            e.HasIndex(t => t.Slug).IsUnique();
            e.Property(t => t.Slug).HasMaxLength(32);
            e.Property(t => t.Name).HasMaxLength(200);
        });

        builder.Entity<TenantMembership>(e =>
        {
            e.HasKey(m => new { m.UserId, m.TenantId });
            e.HasOne(m => m.User).WithMany(u => u.Memberships).HasForeignKey(m => m.UserId);
            e.HasOne(m => m.Tenant).WithMany().HasForeignKey(m => m.TenantId);
        });

        builder.Entity<CollectorAgent>(e =>
        {
            e.HasIndex(a => new { a.TenantId, a.Name }).IsUnique();
            e.HasIndex(a => a.CertificateThumbprint).IsUnique();
            e.HasOne(a => a.Tenant).WithMany(t => t.Agents).HasForeignKey(a => a.TenantId);
            e.Property(a => a.ConfigJson).HasColumnType("jsonb");
        });

        builder.Entity<EnrollmentToken>(e => e.HasIndex(t => t.TokenHash).IsUnique());
        builder.Entity<DropRuleEntity>(e =>
        {
            e.ToTable("DropRules");
            e.Property(r => r.Match).HasMaxLength(16);
            e.HasOne(r => r.Tenant).WithMany().HasForeignKey(r => r.TenantId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<AlertRule>(e =>
        {
            e.HasIndex(a => a.Name).IsUnique();
            e.HasIndex(a => new { a.PackId, a.PackItem });
            e.HasOne(a => a.Tenant).WithMany().HasForeignKey(a => a.TenantId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<AlertFiring>(e =>
        {
            e.HasIndex(f => new { f.AlertRuleId, f.FiredAt });
            e.HasIndex(f => new { f.AlertRuleId, f.SuppressionKey, f.FiredAt });
            e.HasIndex(f => f.FiredAt);
            e.HasOne(f => f.AlertRule).WithMany().HasForeignKey(f => f.AlertRuleId).OnDelete(DeleteBehavior.Cascade);
            e.Property(f => f.ActionResultsJson).HasColumnType("jsonb");
            e.Property(f => f.SampleJson).HasColumnType("jsonb");
        });
        builder.Entity<AppSetting>(e => e.HasKey(s => s.Key));
        builder.Entity<Dashboard>(e =>
        {
            e.HasIndex(d => d.Name).IsUnique();
            e.Property(d => d.LayoutJson).HasColumnType("jsonb");
            e.HasIndex(d => new { d.PackId, d.PackItem });
        });
        builder.Entity<InstalledPack>(e =>
        {
            e.HasKey(p => p.PackId);
            e.Property(p => p.PackId).HasMaxLength(64);
        });
        builder.Entity<AuditEntry>(e =>
        {
            e.HasIndex(a => a.At);
            e.HasIndex(a => new { a.UserId, a.At });
            e.HasIndex(a => new { a.Action, a.At });
            e.HasIndex(a => a.Tenants).HasMethod("gin");
            e.Property(a => a.Actor).HasMaxLength(256);
            e.Property(a => a.Action).HasMaxLength(64);
            e.Property(a => a.Target).HasMaxLength(2000);
            e.Property(a => a.Detail).HasMaxLength(4000);
            e.Property(a => a.ClientIp).HasMaxLength(128);
            e.Property(a => a.Hash).HasMaxLength(64);
        });
        builder.Entity<TenantPack>(e =>
        {
            e.HasKey(p => new { p.TenantId, p.PackId });
            e.Property(p => p.PackId).HasMaxLength(64);
            e.HasOne(p => p.Tenant).WithMany().HasForeignKey(p => p.TenantId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<Microsoft365Connection>(e =>
        {
            e.HasIndex(c => new { c.TenantId, c.DirectoryId }).IsUnique();
            e.Property(c => c.DirectoryId).HasMaxLength(64);
            e.Property(c => c.Name).HasMaxLength(200);
            e.Property(c => c.Cloud).HasMaxLength(16);
            e.Property(c => c.ClientId).HasMaxLength(64);
            e.Property(c => c.ClientSecret).HasMaxLength(2000);
            e.Property(c => c.LastError).HasMaxLength(2000);
            e.HasOne(c => c.Tenant).WithMany().HasForeignKey(c => c.TenantId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<IncidentCase>(e =>
        {
            e.HasIndex(c => c.Number).IsUnique();
            e.Property(c => c.Number).UseIdentityByDefaultColumn();
            e.HasIndex(c => new { c.TenantId, c.Status });
            e.Property(c => c.Title).HasMaxLength(300);
            e.Property(c => c.Summary).HasMaxLength(20000);
            e.Property(c => c.Resolution).HasMaxLength(20000);
            e.Property(c => c.OpenedBy).HasMaxLength(256);
            e.HasOne(c => c.Tenant).WithMany().HasForeignKey(c => c.TenantId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<CaseEntry>(e =>
        {
            e.HasIndex(x => new { x.CaseId, x.At });
            e.Property(x => x.Actor).HasMaxLength(256);
            e.Property(x => x.Text).HasMaxLength(20000);
            e.Property(x => x.Data).HasColumnType("jsonb");
            e.HasOne(x => x.Case).WithMany(c => c.Entries).HasForeignKey(x => x.CaseId).OnDelete(DeleteBehavior.Cascade);
        });
    }
}
