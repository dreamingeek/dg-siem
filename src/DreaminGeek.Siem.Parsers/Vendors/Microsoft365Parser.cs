using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using DreaminGeek.Siem.Core;

namespace DreaminGeek.Siem.Parsers.Vendors;

/// <summary>
/// Microsoft 365 unified audit log records, as the server's Microsoft 365 collector reads them from the Office 365
/// Management Activity API (one JSON record per envelope, input <c>m365:&lt;organization&gt;</c>).
/// <list type="bullet">
/// <item><c>m365.entra</c>: Entra ID (Azure AD) sign-ins (<c>UserLoggedIn</c>, <c>UserLoginFailed</c>) and directory changes
/// (<c>Add member to role.</c>, <c>Consent to application.</c>, <c>Reset user password.</c>, …).</item>
/// <item><c>m365.exchange</c>: Exchange admin cmdlets (<c>New-InboxRule</c>, <c>Set-Mailbox</c>, …) and mailbox activity.</item>
/// <item><c>m365.sharepoint</c>: SharePoint and OneDrive file and sharing activity.</item>
/// <item><c>m365.teams</c>, <c>m365.dlp</c>, and <c>m365.&lt;workload&gt;</c> for the rest (Power BI, Purview, …).</item>
/// </list>
/// <c>event.action</c> is the record's <c>Operation</c>; the user, client address and user agent are the ECS fields, the
/// rest is under <c>m365.*</c>.
/// </summary>
public sealed class Microsoft365Parser : IEventParser
{
    public const string Module = "m365";

    /// <summary>The envelope input the collector uses; the organization's name follows a colon.</summary>
    public const string Input = "m365";

    public string Dataset => "m365";
    public int Priority => 5;

    private static readonly string[] UserTypes =
        ["Regular", "Reserved", "Admin", "DcAdmin", "System", "Application", "ServicePrincipal", "CustomPolicy", "SystemPolicy"];

    public bool CanParse(RawEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        return envelope.Input == Input || envelope.Input.StartsWith(Input + ":", StringComparison.Ordinal);
    }

    public bool TryParse(RawEnvelope envelope, string tenantId, out LogEvent? logEvent)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        logEvent = null;
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(envelope.Message);
        }
        catch (JsonException)
        {
            return false;
        }
        using (doc)
        {
            var j = doc.RootElement;
            if (j.ValueKind != JsonValueKind.Object || Str(j, "Operation") is not { } operation)
            {
                return false;
            }
            var workload = Str(j, "Workload") ?? string.Empty;
            var user = Str(j, "UserId") ?? string.Empty;
            var e = new LogEvent
            {
                TenantId = tenantId,
                Timestamp = Time(Str(j, "CreationTime")) ?? envelope.ReceivedAt,
                HostName = envelope.Input.Length > Input.Length + 1 ? envelope.Input[(Input.Length + 1)..] : string.Empty,
                EventModule = Module,
                EventDataset = DatasetFor(workload, operation),
                EventAction = operation,
                UserName = user,
                Raw = envelope.Message,
            };
            var f = e.Fields;
            f["observer.vendor"] = "Microsoft";
            f["observer.product"] = "Microsoft 365";
            Set(f, "m365.workload", workload);
            Set(f, "m365.id", Str(j, "Id"));
            Set(f, "m365.organization_id", Str(j, "OrganizationId"));
            Set(f, "m365.object_id", Str(j, "ObjectId"));
            Set(f, "m365.result_status", Str(j, "ResultStatus"));
            if (j.TryGetProperty("RecordType", out var rt) && rt.ValueKind == JsonValueKind.Number)
            {
                f["m365.record_type"] = rt.GetRawText();
            }
            if (j.TryGetProperty("UserType", out var ut) && ut.ValueKind == JsonValueKind.Number && ut.TryGetInt32(out var userType))
            {
                f["m365.user_type"] = userType >= 0 && userType < UserTypes.Length ? UserTypes[userType] : userType.ToString(CultureInfo.InvariantCulture);
            }

            var address = Str(j, "ClientIP") ?? Str(j, "ActorIpAddress") ?? Str(j, "ClientIPAddress");
            if (Endpoint(address) is var (ip, port))
            {
                e.SourceIp = ip;
                e.SourcePort = port;
            }

            e.EventOutcome = Outcome(operation, Str(j, "ResultStatus"));
            e.LogLevel = e.EventOutcome == "failure" ? "warning" : "informational";

            Set(f, "event.category", Category(e.EventDataset, operation));
            switch (e.EventDataset)
            {
                case "m365.entra":
                    MapEntra(j, e);
                    break;
                case "m365.exchange":
                    MapExchange(j, e);
                    break;
                case "m365.sharepoint":
                    MapSharePoint(j, e);
                    break;
                case "m365.dlp":
                    MapDlp(j, e);
                    break;
                default:
                    Set(f, "user_agent.original", Str(j, "UserAgent"));
                    Set(f, "m365.team", Str(j, "TeamName"));
                    break;
            }

            e.Message = Message(e, operation, Str(j, "ObjectId"));
            logEvent = e;
            return true;
        }
    }

    public static string DatasetFor(string workload, string operation)
    {
        if (operation.StartsWith("Dlp", StringComparison.OrdinalIgnoreCase))
        {
            return "m365.dlp";
        }
        return workload switch
        {
            "AzureActiveDirectory" => "m365.entra",
            "Exchange" => "m365.exchange",
            "SharePoint" or "OneDrive" => "m365.sharepoint",
            "MicrosoftTeams" => "m365.teams",
            "" => "m365.general",
            _ => "m365." + Slug(workload),
        };
    }

    private static string? Category(string dataset, string operation) => dataset switch
    {
        "m365.entra" when operation is "UserLoggedIn" or "UserLoginFailed" => "authentication",
        "m365.entra" => "iam",
        "m365.exchange" => "email",
        "m365.sharepoint" => "file",
        _ => null,
    };

    private static string Slug(string workload)
    {
        var sb = new StringBuilder(workload.Length);
        foreach (var c in workload)
        {
            if (char.IsAsciiLetterOrDigit(c))
            {
                sb.Append(char.ToLowerInvariant(c));
            }
        }
        return sb.Length > 0 ? sb.ToString() : "general";
    }

    private static string Outcome(string operation, string? status)
    {
        if (operation == "UserLoginFailed")
        {
            return "failure";
        }
        return status switch
        {
            null or "" => string.Empty,
            _ when status.Equals("Succeeded", StringComparison.OrdinalIgnoreCase) || status.Equals("Success", StringComparison.OrdinalIgnoreCase)
                || status.Equals("True", StringComparison.OrdinalIgnoreCase) || status.Equals("PartiallySucceeded", StringComparison.OrdinalIgnoreCase) => "success",
            _ when status.Equals("Failed", StringComparison.OrdinalIgnoreCase) || status.Equals("Failure", StringComparison.OrdinalIgnoreCase)
                || status.Equals("False", StringComparison.OrdinalIgnoreCase) => "failure",
            _ => string.Empty,
        };
    }

    private static void MapEntra(JsonElement j, LogEvent e)
    {
        var f = e.Fields;
        Set(f, "m365.application_id", Str(j, "ApplicationId"));
        Set(f, "m365.logon_error", Str(j, "LogonError"));
        Set(f, "m365.error_number", Str(j, "ErrorNumber"));
        foreach (var (name, value) in NameValues(j, "ExtendedProperties"))
        {
            switch (name)
            {
                case "UserAgent":
                    Set(f, "user_agent.original", value);
                    break;
                case "RequestType":
                    Set(f, "m365.request_type", value);
                    break;
                case "ResultStatusDetail":
                    Set(f, "m365.result_status_detail", value);
                    break;
                case "UserAuthenticationMethod":
                    Set(f, "m365.auth_method", value);
                    break;
                case "additionalDetails":
                    Set(f, "m365.additional_details", Truncate(value, 1000));
                    break;
            }
        }
        foreach (var (name, value) in NameValues(j, "DeviceProperties"))
        {
            switch (name)
            {
                case "OS":
                    Set(f, "os.name", value);
                    break;
                case "BrowserType":
                    Set(f, "user_agent.name", value);
                    break;
                case "DisplayName":
                    Set(f, "m365.device.name", value);
                    break;
                case "IsCompliant":
                    Set(f, "m365.device.compliant", value);
                    break;
                case "TrustType":
                    Set(f, "m365.device.trust_type", value);
                    break;
            }
        }
        // Who a directory change applied to: the target's user principal name (type 5) or its first readable ID.
        if (j.TryGetProperty("Target", out var targets) && targets.ValueKind == JsonValueKind.Array)
        {
            string? upn = null, any = null;
            foreach (var t in targets.EnumerateArray())
            {
                if (Str(t, "ID") is not { } id)
                {
                    continue;
                }
                if (t.TryGetProperty("Type", out var type) && type.ValueKind == JsonValueKind.Number && type.GetInt32() == 5)
                {
                    upn ??= id;
                }
                else if (any is null && !Guid.TryParse(id, out _) && !id.Contains('_', StringComparison.Ordinal))
                {
                    any = id;
                }
            }
            Set(f, "m365.target", upn ?? any);
        }
        ModifiedProperties(j, f);
    }

    private static void MapExchange(JsonElement j, LogEvent e)
    {
        var f = e.Fields;
        Set(f, "m365.mailbox", Str(j, "MailboxOwnerUPN"));
        Set(f, "m365.client_info", Str(j, "ClientInfoString"));
        Set(f, "m365.logon_type", j.TryGetProperty("LogonType", out var lt) && lt.ValueKind == JsonValueKind.Number
            ? lt.GetInt32() switch { 0 => "Owner", 1 => "Admin", 2 => "Delegate", var n => n.ToString(CultureInfo.InvariantCulture) }
            : null);
        Set(f, "m365.external_access", j.TryGetProperty("ExternalAccess", out var ext) && ext.ValueKind is JsonValueKind.True or JsonValueKind.False ? ext.GetRawText() : null);
        if (j.TryGetProperty("Item", out var item) && item.ValueKind == JsonValueKind.Object)
        {
            Set(f, "email.subject", Str(item, "Subject"));
            if (item.TryGetProperty("ParentFolder", out var folder) && folder.ValueKind == JsonValueKind.Object)
            {
                Set(f, "m365.folder", Str(folder, "Path"));
            }
        }
        // Cmdlet parameters, e.g. New-InboxRule's ForwardTo or Set-Mailbox's ForwardingSmtpAddress.
        var parameters = NameValues(j, "Parameters").ToList();
        if (parameters.Count > 0)
        {
            Set(f, "m365.parameters", Truncate(string.Join("; ", parameters.Select(p => $"{p.Name}={p.Value}")), 2000));
            foreach (var (name, value) in parameters)
            {
                if (name is "ForwardTo" or "ForwardAsAttachmentTo" or "RedirectTo" or "ForwardingSmtpAddress" or "ForwardingAddress")
                {
                    Set(f, "m365.forward_to", value);
                }
            }
        }
    }

    private static void MapSharePoint(JsonElement j, LogEvent e)
    {
        var f = e.Fields;
        Set(f, "user_agent.original", Str(j, "UserAgent"));
        Set(f, "file.name", Str(j, "SourceFileName"));
        Set(f, "file.extension", Str(j, "SourceFileExtension"));
        Set(f, "file.directory", Str(j, "SourceRelativeUrl"));
        Set(f, "m365.site_url", Str(j, "SiteUrl"));
        Set(f, "m365.target", Str(j, "TargetUserOrGroupName"));
        Set(f, "m365.target_type", Str(j, "TargetUserOrGroupType"));
        Set(f, "m365.event_source", Str(j, "EventSource"));
        if (Str(j, "ObjectId") is { } url && url.StartsWith("http", StringComparison.OrdinalIgnoreCase))
        {
            f["url.original"] = url;
        }
    }

    private static void MapDlp(JsonElement j, LogEvent e)
    {
        var f = e.Fields;
        if (!j.TryGetProperty("PolicyDetails", out var policies) || policies.ValueKind != JsonValueKind.Array)
        {
            return;
        }
        var names = new List<string>();
        var rules = new List<string>();
        foreach (var p in policies.EnumerateArray())
        {
            if (Str(p, "PolicyName") is { } name)
            {
                names.Add(name);
            }
            if (p.TryGetProperty("Rules", out var rs) && rs.ValueKind == JsonValueKind.Array)
            {
                foreach (var r in rs.EnumerateArray())
                {
                    if (Str(r, "RuleName") is { } rule)
                    {
                        rules.Add(rule);
                    }
                    Set(f, "m365.dlp.severity", Str(r, "Severity"));
                }
            }
        }
        Set(f, "m365.dlp.policy", string.Join(", ", names));
        Set(f, "m365.dlp.rule", string.Join(", ", rules));
        if (j.TryGetProperty("SharePointMetaData", out var sp) && sp.ValueKind == JsonValueKind.Object)
        {
            Set(f, "file.name", Str(sp, "FileName"));
            Set(f, "url.original", Str(sp, "FilePathUrl"));
        }
        if (j.TryGetProperty("ExchangeMetaData", out var ex) && ex.ValueKind == JsonValueKind.Object)
        {
            Set(f, "email.subject", Str(ex, "Subject"));
            Set(f, "email.from.address", Str(ex, "From"));
        }
    }

    /// <summary>Directory changes list what changed: <c>Role.DisplayName: → Global Administrator</c>.</summary>
    private static void ModifiedProperties(JsonElement j, Dictionary<string, string> f)
    {
        if (!j.TryGetProperty("ModifiedProperties", out var props) || props.ValueKind != JsonValueKind.Array)
        {
            return;
        }
        var parts = new List<string>();
        foreach (var p in props.EnumerateArray())
        {
            if (Str(p, "Name") is not { } name || name is "Included Updated Properties" || name.EndsWith(".ObjectID", StringComparison.Ordinal)
                || name.EndsWith(".TemplateId", StringComparison.Ordinal) || name.EndsWith(".WellKnownObjectName", StringComparison.Ordinal))
            {
                continue;
            }
            var oldValue = Compact(Str(p, "OldValue"));
            var newValue = Compact(Str(p, "NewValue"));
            if (name == "Role.DisplayName" && newValue.Length > 0)
            {
                f["m365.role"] = newValue;
            }
            parts.Add($"{name}: {oldValue} → {newValue}");
        }
        Set(f, "m365.modified_properties", Truncate(string.Join("; ", parts), 2000));
    }

    /// <summary>Values often come as JSON arrays of one string (<c>["Global Administrator"]</c>).</summary>
    private static string Compact(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }
        var v = value.Trim();
        if (v.StartsWith("[\"", StringComparison.Ordinal) && v.EndsWith("\"]", StringComparison.Ordinal) && v.IndexOf("\",", StringComparison.Ordinal) < 0)
        {
            v = v[2..^2];
        }
        return Truncate(v, 300);
    }

    private static string Message(LogEvent e, string operation, string? objectId)
    {
        var sb = new StringBuilder();
        sb.Append(e.UserName.Length > 0 ? e.UserName : "(no user)").Append(' ').Append(operation.TrimEnd('.'));
        var target = e.Fields.GetValueOrDefault("m365.target") ?? e.Fields.GetValueOrDefault("file.name") ?? objectId;
        if (!string.IsNullOrEmpty(target) && !string.Equals(target, e.UserName, StringComparison.OrdinalIgnoreCase))
        {
            sb.Append(": ").Append(Truncate(target, 200));
        }
        if (e.Fields.GetValueOrDefault("m365.role") is { } role)
        {
            sb.Append(" (").Append(role).Append(')');
        }
        if (e.Fields.GetValueOrDefault("m365.logon_error") is { } error && error.Length > 0)
        {
            sb.Append(" (").Append(error).Append(')');
        }
        return sb.ToString();
    }

    /// <summary>Client addresses come as <c>203.0.113.5</c>, <c>203.0.113.5:51234</c>, <c>[2001:db8::5]:443</c> or <c>::ffff:203.0.113.5</c>.</summary>
    public static (string Ip, ushort Port)? Endpoint(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }
        var t = text.Trim();
        IPAddress? address;
        ushort port = 0;
        // With a port: "[v6]:port" or "v4:port". Otherwise a bare v4 or v6 address.
        if (t.StartsWith('[') || t.Count(c => c == ':') == 1)
        {
            if (!IPEndPoint.TryParse(t, out var endpoint))
            {
                return null;
            }
            address = endpoint.Address;
            port = (ushort)Math.Clamp(endpoint.Port, 0, ushort.MaxValue);
        }
        else if (!IPAddress.TryParse(t, out address))
        {
            return null;
        }
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        else if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            address.ScopeId = 0;
        }
        return (address.ToString(), port);
    }

    private static IEnumerable<(string Name, string Value)> NameValues(JsonElement j, string property)
    {
        if (!j.TryGetProperty(property, out var list) || list.ValueKind != JsonValueKind.Array)
        {
            yield break;
        }
        foreach (var item in list.EnumerateArray())
        {
            if (Str(item, "Name") is { } name && Str(item, "Value") is { } value)
            {
                yield return (name, value);
            }
        }
    }

    private static DateTimeOffset? Time(string? text) =>
        text is not null && DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t)
            ? t : null;

    private static string? Str(JsonElement j, string name) =>
        j.ValueKind == JsonValueKind.Object && j.TryGetProperty(name, out var v)
            ? v.ValueKind switch
            {
                JsonValueKind.String => v.GetString(),
                JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => v.GetRawText(),
                _ => null,
            }
            : null;

    private static void Set(Dictionary<string, string> fields, string key, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            fields[key] = value;
        }
    }

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max] + "…";
}
