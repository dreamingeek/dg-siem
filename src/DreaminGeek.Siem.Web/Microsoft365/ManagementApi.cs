using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace DreaminGeek.Siem.Web.Microsoft365;

public sealed class Microsoft365Options
{
    public const string SectionName = "Microsoft365";

    /// <summary>How often each organization is checked for new audit content.</summary>
    public int PollMinutes { get; set; } = 5;

    /// <summary>Replaces the sign-in endpoint (<c>https://login.microsoftonline.com</c>) for every cloud. For testing.</summary>
    public string? LoginUrl { get; set; }

    /// <summary>Replaces the Management Activity API endpoint for every cloud. For testing.</summary>
    public string? ApiUrl { get; set; }
}

/// <summary>A Management Activity API content type, with what it holds in plain words.</summary>
public sealed record ContentTypeInfo(string Id, string Label, string Help);

public static class Microsoft365Catalog
{
    public static IReadOnlyList<ContentTypeInfo> ContentTypes { get; } =
    [
        new("Audit.AzureActiveDirectory", "Entra ID", "Sign-ins and failed sign-ins, user, group, role and app changes."),
        new("Audit.Exchange", "Exchange", "Mailbox rules, forwarding, permissions, admin changes and mailbox access."),
        new("Audit.SharePoint", "SharePoint and OneDrive", "File access, downloads, sharing and site changes."),
        new("Audit.General", "Everything else", "Teams, Power BI, Purview, Defender alerts, Forms, Stream and other workloads."),
        new("DLP.All", "Data loss prevention", "DLP policy matches. Needs the ActivityFeed.ReadDlp permission too."),
    ];

    public static IReadOnlyList<string> DefaultContentTypes { get; } =
        ["Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.SharePoint", "Audit.General"];

    /// <summary>Microsoft's clouds: name, label, sign-in endpoint, API endpoint.</summary>
    public static IReadOnlyList<(string Id, string Label, string Login, string Api)> Clouds { get; } =
    [
        ("Commercial", "Commercial (most organizations)", "https://login.microsoftonline.com", "https://manage.office.com"),
        ("Gcc", "GCC", "https://login.microsoftonline.com", "https://manage-gcc.office.com"),
        ("GccHigh", "GCC High", "https://login.microsoftonline.us", "https://manage.office365.us"),
        ("DoD", "DoD", "https://login.microsoftonline.us", "https://manage.protection.apps.mil"),
    ];
}

/// <summary>A blob of audit records the API says is available.</summary>
public sealed record ContentBlob(string ContentId, string ContentUri, DateTimeOffset Created);

public sealed class Microsoft365Exception(string message, string? code = null) : Exception(message)
{
    /// <summary>Microsoft's error code, e.g. <c>AF20022</c> or <c>AADSTS7000215</c>.</summary>
    public string? Code { get; } = code;
}

/// <summary>
/// The Office 365 Management Activity API for one organization, signed in with an app registration's client
/// credentials (client secret). Only sends its token to the organization's own API endpoint.
/// </summary>
public sealed class ManagementApi
{
    private const int MaxThrottleRetries = 4;
    private readonly HttpClient _http;
    private readonly string _login;
    private readonly string _api;
    private readonly string _directoryId;
    private readonly string _clientId;
    private readonly string _secret;
    private string? _token;
    private DateTimeOffset _tokenExpires;

    public ManagementApi(HttpClient http, string cloud, string directoryId, string clientId, string secret, Microsoft365Options options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var c = Microsoft365Catalog.Clouds.FirstOrDefault(x => x.Id == cloud);
        if (c.Id is null)
        {
            c = Microsoft365Catalog.Clouds[0];
        }
        _http = http;
        _login = (options.LoginUrl ?? c.Login).TrimEnd('/');
        _api = (options.ApiUrl ?? c.Api).TrimEnd('/');
        Scope = c.Api + "/.default";
        _directoryId = directoryId;
        _clientId = clientId;
        _secret = secret;
    }

    private string Scope { get; }

    private string Root => $"{_api}/api/v1.0/{Uri.EscapeDataString(_directoryId)}/activity/feed";

    /// <summary>Throttling is counted per publisher; each organization counts as its own.</summary>
    private string Publisher => "PublisherIdentifier=" + Uri.EscapeDataString(_directoryId);

    /// <summary>Signs in (or reuses the token until 5 minutes before it expires).</summary>
    public async Task<string> TokenAsync(CancellationToken ct)
    {
        if (_token is not null && DateTimeOffset.UtcNow < _tokenExpires)
        {
            return _token;
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, $"{_login}/{Uri.EscapeDataString(_directoryId)}/oauth2/v2.0/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = _clientId,
                ["client_secret"] = _secret,
                ["scope"] = Scope,
                ["grant_type"] = "client_credentials",
            }),
        };
        using var response = await _http.SendAsync(request, ct);
        var body = await response.Content.ReadAsStringAsync(ct);
        using var doc = TryParse(body);
        var root = doc?.RootElement;
        if (!response.IsSuccessStatusCode || root?.TryGetProperty("access_token", out var token) != true)
        {
            var description = root is { ValueKind: JsonValueKind.Object } r && r.TryGetProperty("error_description", out var d) ? d.GetString() : null;
            var firstLine = description?.Split('\n', 2)[0].Trim();
            var code = firstLine?.Split(':', 2)[0];
            throw new Microsoft365Exception(SignInProblem(code, firstLine ?? $"HTTP {(int)response.StatusCode}"), code);
        }
        _token = token.GetString();
        var seconds = root.Value.TryGetProperty("expires_in", out var e) && e.TryGetInt32(out var s) ? s : 3600;
        _tokenExpires = DateTimeOffset.UtcNow.AddSeconds(Math.Max(60, seconds - 300));
        return _token!;
    }

    /// <summary>Content types and whether each subscription is enabled.</summary>
    public async Task<Dictionary<string, bool>> SubscriptionsAsync(CancellationToken ct)
    {
        using var doc = await GetJsonAsync($"{Root}/subscriptions/list?{Publisher}", ct);
        var result = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        if (doc.RootElement.ValueKind == JsonValueKind.Array)
        {
            foreach (var s in doc.RootElement.EnumerateArray())
            {
                if (s.TryGetProperty("contentType", out var t) && t.GetString() is { } type)
                {
                    result[type] = s.TryGetProperty("status", out var st) && string.Equals(st.GetString(), "enabled", StringComparison.OrdinalIgnoreCase);
                }
            }
        }
        return result;
    }

    public async Task StartSubscriptionAsync(string contentType, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Post, $"{Root}/subscriptions/start?contentType={Uri.EscapeDataString(contentType)}&{Publisher}", ct);
    }

    /// <summary>Blobs that became available in [<paramref name="start"/>, <paramref name="end"/>), at most 24 hours apart.</summary>
    public async Task<List<ContentBlob>> ContentAsync(string contentType, DateTimeOffset start, DateTimeOffset end, CancellationToken ct)
    {
        var blobs = new List<ContentBlob>();
        string? url = $"{Root}/subscriptions/content?contentType={Uri.EscapeDataString(contentType)}&startTime={Format(start)}&endTime={Format(end)}&{Publisher}";
        for (var page = 0; url is not null && page < 1000; page++)
        {
            using var response = await SendAsync(HttpMethod.Get, url, ct);
            var body = await response.Content.ReadAsStringAsync(ct);
            using (var doc = TryParse(body))
            {
                if (doc?.RootElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (var b in doc.RootElement.EnumerateArray())
                    {
                        if (b.TryGetProperty("contentId", out var id) && b.TryGetProperty("contentUri", out var uri) && id.GetString() is { } contentId
                            && uri.GetString() is { } contentUri)
                        {
                            var created = b.TryGetProperty("contentCreated", out var c) && c.ValueKind == JsonValueKind.String
                                && DateTimeOffset.TryParse(c.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t) ? t : start;
                            blobs.Add(new ContentBlob(contentId, contentUri, created));
                        }
                    }
                }
            }
            url = response.Headers.TryGetValues("NextPageUri", out var next) ? next.FirstOrDefault() : null;
        }
        return blobs;
    }

    /// <summary>The audit records in one blob: the raw JSON of each.</summary>
    public async Task<List<string>> RecordsAsync(string contentUri, CancellationToken ct)
    {
        using var doc = await GetJsonAsync(contentUri, ct);
        var records = new List<string>();
        if (doc.RootElement.ValueKind == JsonValueKind.Array)
        {
            foreach (var r in doc.RootElement.EnumerateArray())
            {
                if (r.ValueKind == JsonValueKind.Object)
                {
                    records.Add(r.GetRawText());
                }
            }
        }
        return records;
    }

    private async Task<JsonDocument> GetJsonAsync(string url, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Get, url, ct);
        var body = await response.Content.ReadAsStringAsync(ct);
        return TryParse(body) ?? throw new Microsoft365Exception("The Management Activity API didn't return JSON.");
    }

    /// <summary>Sends an authorized request, waiting out throttling; throws with Microsoft's error on failure.</summary>
    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string url, CancellationToken ct)
    {
        // The token only ever goes to this organization's API endpoint, whatever URL a response hands back.
        if (!url.StartsWith(_api + "/", StringComparison.OrdinalIgnoreCase))
        {
            throw new Microsoft365Exception($"Refusing to send the token to {new Uri(url).Host}, which isn't the Management Activity API.");
        }
        for (var attempt = 0; ; attempt++)
        {
            var token = await TokenAsync(ct);
            using var request = new HttpRequestMessage(method, url);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (method == HttpMethod.Post)
            {
                request.Content = new StringContent(string.Empty);
            }
            var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            if (response.IsSuccessStatusCode)
            {
                return response;
            }
            using (response)
            {
                var body = await response.Content.ReadAsStringAsync(ct);
                var (code, message) = Error(body);
                var throttled = response.StatusCode == HttpStatusCode.TooManyRequests || code == "AF429";
                if ((throttled || (int)response.StatusCode >= 500) && attempt < MaxThrottleRetries)
                {
                    var wait = response.Headers.RetryAfter?.Delta ?? TimeSpan.FromSeconds(5 * (attempt + 1) * (attempt + 1));
                    await Task.Delay(wait > TimeSpan.FromMinutes(2) ? TimeSpan.FromMinutes(2) : wait, ct);
                    continue;
                }
                if (response.StatusCode == HttpStatusCode.Unauthorized && attempt == 0)
                {
                    _token = null;
                    continue;
                }
                throw new Microsoft365Exception(ApiProblem(code, message ?? $"HTTP {(int)response.StatusCode} {response.ReasonPhrase}"), code);
            }
        }
    }

    internal static string Format(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture);

    private static (string? Code, string? Message) Error(string body)
    {
        using var doc = TryParse(body);
        if (doc?.RootElement is { ValueKind: JsonValueKind.Object } root && root.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.Object)
        {
            return (e.TryGetProperty("code", out var c) ? c.GetString() : null, e.TryGetProperty("message", out var m) ? m.GetString() : null);
        }
        return (null, string.IsNullOrWhiteSpace(body) ? null : body.Length > 300 ? body[..300] : body);
    }

    /// <summary>The common sign-in failures, in words that say what to fix.</summary>
    internal static string SignInProblem(string? code, string detail) => code switch
    {
        "AADSTS90002" => "Microsoft doesn't know that directory (tenant) ID. Check it in Entra ID → Overview.",
        "AADSTS700016" => "There's no app with that application (client) ID in this organization. Check the ID, and that an admin has consented to the app in this organization.",
        "AADSTS7000215" => "The client secret is wrong. Use the secret's Value, not its Secret ID.",
        "AADSTS7000222" => "The client secret has expired. Create a new one under the app's Certificates & secrets and save it here.",
        _ => "Couldn't sign in to Microsoft: " + detail,
    };

    internal static string ApiProblem(string? code, string detail) => code switch
    {
        "AF10001" => "The app doesn't have the ActivityFeed.Read permission (Office 365 Management APIs, Application), or an admin hasn't granted consent.",
        "AF20010" or "AF20012" or "AF20013" => "The app signed in to a different organization than the directory ID. Check the directory (tenant) ID.",
        "AF20022" or "AF20023" => "The subscription for this content type isn't enabled yet. DG SIEM starts it; content follows within 12 hours.",
        "AF20051" => "That content is more than 7 days old and no longer available.",
        _ when detail.Contains("not enabled", StringComparison.OrdinalIgnoreCase) && detail.Contains("audit", StringComparison.OrdinalIgnoreCase)
            => "Auditing is turned off for this organization. Turn it on in Microsoft Purview → Audit (it can take a few hours).",
        _ => $"Management Activity API: {detail}{(code is null ? "" : $" ({code})")}",
    };

    private static JsonDocument? TryParse(string body)
    {
        try
        {
            return string.IsNullOrWhiteSpace(body) ? null : JsonDocument.Parse(body);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
