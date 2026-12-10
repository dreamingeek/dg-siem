using System.Net;
using System.Text;
using DreaminGeek.Siem.Core;
using DreaminGeek.Siem.Parsers;
using DreaminGeek.Siem.Parsers.Vendors;
using DreaminGeek.Siem.Web.Microsoft365;

namespace DreaminGeek.Siem.Tests;

public sealed class Microsoft365Tests
{
    private static readonly DateTimeOffset Received = new(2026, 12, 10, 16, 0, 0, TimeSpan.Zero);
    private readonly ParserRegistry _registry = new([new Microsoft365Parser(), new AuthentikParser(), new SyslogParser()]);

    private LogEvent Parse(string record) => _registry.Parse(new RawEnvelope(Received, "m365:contoso.example.com", null, record), "acme");

    // Shapes from the Management Activity API schema (common schema plus each workload's own fields).
    private const string SignIn =
        """{"CreationTime":"2026-12-10T15:04:05","Id":"6a1e0b3c-0000-4000-8000-000000000001","Operation":"UserLoggedIn","OrganizationId":"11111111-2222-3333-4444-555555555555","RecordType":15,"ResultStatus":"Success","UserKey":"10032001A2B3C4D5","UserType":0,"Version":1,"Workload":"AzureActiveDirectory","ClientIP":"203.0.113.7","ObjectId":"00000002-0000-0ff1-ce00-000000000000","UserId":"jdoe@example.com","AzureActiveDirectoryEventType":1,"ExtendedProperties":[{"Name":"ResultStatusDetail","Value":"Success"},{"Name":"UserAgent","Value":"Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},{"Name":"RequestType","Value":"OAuth2:Authorize"}],"ModifiedProperties":[],"Actor":[{"ID":"jdoe@example.com","Type":5}],"ActorContextId":"11111111-2222-3333-4444-555555555555","ActorIpAddress":"203.0.113.7","InterSystemsId":"b1","IntraSystemId":"c2","SupportTicketId":"","Target":[{"ID":"00000002-0000-0ff1-ce00-000000000000","Type":0}],"TargetContextId":"11111111-2222-3333-4444-555555555555","ApplicationId":"00000002-0000-0ff1-ce00-000000000000","DeviceProperties":[{"Name":"OS","Value":"Windows10"},{"Name":"BrowserType","Value":"Edge"},{"Name":"IsCompliant","Value":"False"}],"ErrorNumber":"0"}""";

    private const string SignInFailed =
        """{"CreationTime":"2026-12-10T15:05:00","Id":"6a1e0b3c-0000-4000-8000-000000000002","Operation":"UserLoginFailed","OrganizationId":"11111111-2222-3333-4444-555555555555","RecordType":15,"ResultStatus":"Failed","UserKey":"Not Available","UserType":0,"Workload":"AzureActiveDirectory","ClientIP":"198.51.100.23","ObjectId":"Unknown","UserId":"admin@example.com","ExtendedProperties":[{"Name":"ResultStatusDetail","Value":"Success"},{"Name":"UserAgent","Value":"python-requests/2.32"},{"Name":"RequestType","Value":"OrgIdWsTrust2:process"}],"LogonError":"InvalidUserNameOrPassword","ErrorNumber":"50126"}""";

    private const string RoleAdded =
        """{"CreationTime":"2026-12-10T15:06:00","Id":"6a1e0b3c-0000-4000-8000-000000000003","Operation":"Add member to role.","OrganizationId":"11111111-2222-3333-4444-555555555555","RecordType":8,"ResultStatus":"Success","UserType":0,"Workload":"AzureActiveDirectory","ObjectId":"mallory@example.com","UserId":"jdoe@example.com","Actor":[{"ID":"jdoe@example.com","Type":5}],"Target":[{"ID":"User_8f2c","Type":2},{"ID":"8f2c0000-0000-4000-8000-000000000009","Type":2},{"ID":"mallory@example.com","Type":5}],"ModifiedProperties":[{"Name":"Role.ObjectID","NewValue":"62e90394-69f5-4237-9190-012177145e10","OldValue":""},{"Name":"Role.DisplayName","NewValue":"Global Administrator","OldValue":""},{"Name":"Role.TemplateId","NewValue":"62e90394-69f5-4237-9190-012177145e10","OldValue":""}]}""";

    private const string InboxRule =
        """{"CreationTime":"2026-12-10T15:07:00","Id":"6a1e0b3c-0000-4000-8000-000000000004","Operation":"New-InboxRule","OrganizationId":"11111111-2222-3333-4444-555555555555","RecordType":1,"ResultStatus":"True","UserKey":"10032001A2B3C4D5","UserType":2,"Workload":"Exchange","ClientIP":"[2001:db8::5]:51234","ObjectId":"jdoe@example.com\\Invoices","UserId":"jdoe@example.com","Parameters":[{"Name":"Name","Value":"Invoices"},{"Name":"From","Value":"billing@example.net"},{"Name":"ForwardTo","Value":"drop@example.org"},{"Name":"DeleteMessage","Value":"True"}],"ExternalAccess":false,"OrganizationName":"contoso.example.com","OriginatingServer":"EX1"}""";

    private const string Download =
        """{"CreationTime":"2026-12-10T15:08:00","Id":"6a1e0b3c-0000-4000-8000-000000000005","Operation":"FileDownloaded","OrganizationId":"11111111-2222-3333-4444-555555555555","RecordType":6,"UserKey":"i:0h.f|membership|10032001a2b3c4d5@live.com","UserType":0,"Workload":"OneDrive","ClientIP":"::ffff:192.0.2.44","ObjectId":"https://contoso-my.sharepoint.com/personal/jdoe_example_com/Documents/Q4 payroll.xlsx","UserId":"jdoe@example.com","EventSource":"SharePoint","ItemType":"File","SiteUrl":"https://contoso-my.sharepoint.com/personal/jdoe_example_com/","SourceFileExtension":"xlsx","SourceFileName":"Q4 payroll.xlsx","SourceRelativeUrl":"Documents","UserAgent":"OneDriveMpc-Transform_Thumbnail/1.0"}""";

    [Fact]
    public void Sign_in_maps_to_ecs()
    {
        var e = Parse(SignIn);
        Assert.Equal("m365.entra", e.EventDataset);
        Assert.Equal("m365", e.EventModule);
        Assert.Equal("UserLoggedIn", e.EventAction);
        Assert.Equal("success", e.EventOutcome);
        Assert.Equal("jdoe@example.com", e.UserName);
        Assert.Equal("203.0.113.7", e.SourceIp);
        Assert.Equal("contoso.example.com", e.HostName);
        Assert.Equal(new DateTimeOffset(2026, 12, 10, 15, 4, 5, TimeSpan.Zero), e.Timestamp);
        Assert.Equal("authentication", e.Fields["event.category"]);
        Assert.Equal("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", e.Fields["user_agent.original"]);
        Assert.Equal("OAuth2:Authorize", e.Fields["m365.request_type"]);
        Assert.Equal("Windows10", e.Fields["os.name"]);
        Assert.Equal("Edge", e.Fields["user_agent.name"]);
        Assert.Equal("Regular", e.Fields["m365.user_type"]);
        Assert.Equal("15", e.Fields["m365.record_type"]);
        Assert.Equal(SignIn, e.Raw);
    }

    [Fact]
    public void Failed_sign_in_is_a_failure_with_the_reason()
    {
        var e = Parse(SignInFailed);
        Assert.Equal("failure", e.EventOutcome);
        Assert.Equal("warning", e.LogLevel);
        Assert.Equal("InvalidUserNameOrPassword", e.Fields["m365.logon_error"]);
        Assert.Equal("50126", e.Fields["m365.error_number"]);
        Assert.Equal("198.51.100.23", e.SourceIp);
        Assert.Equal("admin@example.com UserLoginFailed: Unknown (InvalidUserNameOrPassword)", e.Message);
    }

    [Fact]
    public void Role_assignment_names_the_target_and_role()
    {
        var e = Parse(RoleAdded);
        Assert.Equal("iam", e.Fields["event.category"]);
        Assert.Equal("mallory@example.com", e.Fields["m365.target"]);
        Assert.Equal("Global Administrator", e.Fields["m365.role"]);
        Assert.Equal("Role.DisplayName:  → Global Administrator", e.Fields["m365.modified_properties"]);
        Assert.Equal("jdoe@example.com Add member to role: mallory@example.com (Global Administrator)", e.Message);
    }

    [Fact]
    public void Inbox_rule_keeps_parameters_and_forwarding_address()
    {
        var e = Parse(InboxRule);
        Assert.Equal("m365.exchange", e.EventDataset);
        Assert.Equal("success", e.EventOutcome);
        Assert.Equal("2001:db8::5", e.SourceIp);
        Assert.Equal(51234, e.SourcePort);
        Assert.Equal("drop@example.org", e.Fields["m365.forward_to"]);
        Assert.Equal("Name=Invoices; From=billing@example.net; ForwardTo=drop@example.org; DeleteMessage=True", e.Fields["m365.parameters"]);
        Assert.Equal("Admin", e.Fields["m365.user_type"]);
    }

    [Fact]
    public void OneDrive_download_is_file_activity()
    {
        var e = Parse(Download);
        Assert.Equal("m365.sharepoint", e.EventDataset);
        Assert.Equal("OneDrive", e.Fields["m365.workload"]);
        Assert.Equal("192.0.2.44", e.SourceIp);
        Assert.Equal("Q4 payroll.xlsx", e.Fields["file.name"]);
        Assert.Equal("xlsx", e.Fields["file.extension"]);
        Assert.StartsWith("https://contoso-my.sharepoint.com/personal/", e.Fields["url.original"], StringComparison.Ordinal);
        Assert.Equal(string.Empty, e.EventOutcome);
    }

    [Theory]
    [InlineData("MicrosoftTeams", "TeamMemberAdded", "m365.teams")]
    [InlineData("PowerBI", "ViewReport", "m365.powerbi")]
    [InlineData("SecurityComplianceCenter", "AlertTriggered", "m365.securitycompliancecenter")]
    [InlineData("Exchange", "DlpRuleMatch", "m365.dlp")]
    [InlineData("", "Something", "m365.general")]
    public void Other_workloads_get_their_own_dataset(string workload, string operation, string dataset) =>
        Assert.Equal(dataset, Microsoft365Parser.DatasetFor(workload, operation));

    [Fact]
    public void Lines_from_other_inputs_are_left_to_other_parsers()
    {
        var e = _registry.Parse(new RawEnvelope(Received, "syslog-udp", "192.0.2.1", SignIn), "acme");
        Assert.NotEqual("m365.entra", e.EventDataset);
    }

    [Theory]
    [InlineData("203.0.113.7", "203.0.113.7", 0)]
    [InlineData("203.0.113.7:443", "203.0.113.7", 443)]
    [InlineData("[2001:db8::5]:51234", "2001:db8::5", 51234)]
    [InlineData("2001:db8::5", "2001:db8::5", 0)]
    [InlineData("::ffff:192.0.2.44", "192.0.2.44", 0)]
    public void Client_addresses_are_normalized(string text, string ip, int port) =>
        Assert.Equal((ip, (ushort)port), Microsoft365Parser.Endpoint(text));

    [Fact]
    public void Windows_cover_the_gap_in_24_hour_steps_within_7_days()
    {
        var now = new DateTimeOffset(2026, 12, 10, 16, 0, 0, 500, TimeSpan.Zero);
        var windows = Microsoft365Collector.Windows(now.AddDays(-30), now, TimeSpan.Zero).ToList();
        Assert.Equal(now - Microsoft365Collector.MaxLookback - TimeSpan.FromMilliseconds(500), windows[0].Start);
        Assert.All(windows, w => Assert.True(w.End - w.Start <= TimeSpan.FromHours(24)));
        Assert.All(windows.Zip(windows.Skip(1)), p => Assert.Equal(p.First.End, p.Second.Start));
        Assert.Equal(new DateTimeOffset(2026, 12, 10, 16, 0, 0, TimeSpan.Zero), windows[^1].End);

        var recent = Microsoft365Collector.Windows(now.AddMinutes(-5), now, Microsoft365Collector.Overlap).ToList();
        Assert.Single(recent);
        Assert.InRange(recent[0].End - recent[0].Start, TimeSpan.FromSeconds(1199), TimeSpan.FromSeconds(1201));
        Assert.Empty(Microsoft365Collector.Windows(now, now, TimeSpan.Zero));
    }

    [Fact]
    public void Cursors_round_trip_and_survive_garbage()
    {
        Assert.Empty(Microsoft365Collector.ReadCursors(null));
        Assert.Empty(Microsoft365Collector.ReadCursors("not json"));
        var t = new DateTimeOffset(2026, 12, 10, 1, 2, 3, TimeSpan.Zero);
        Assert.Equal(t, Microsoft365Collector.ReadCursors(System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, DateTimeOffset> { ["Audit.Exchange"] = t }))["Audit.Exchange"]);
    }

    [Fact]
    public async Task Api_signs_in_pages_through_content_and_reads_records()
    {
        var handler = new FakeMicrosoft();
        handler.Pages.Add([("c1", "2026-12-10T10:00:00.000Z")]);
        handler.Pages.Add([("c2", "2026-12-10T11:00:00.000Z")]);
        var api = Api(handler);

        var subs = await api.SubscriptionsAsync(CancellationToken.None);
        Assert.True(subs["Audit.Exchange"]);
        Assert.False(subs["Audit.SharePoint"]);

        var blobs = await api.ContentAsync("Audit.Exchange", new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2026, 12, 11, 0, 0, 0, TimeSpan.Zero), CancellationToken.None);
        Assert.Equal(["c1", "c2"], blobs.Select(b => b.ContentId));
        Assert.Contains("startTime=2026-12-10T00:00:00&endTime=2026-12-11T00:00:00", handler.Requests.First(r => r.Contains("/content?", StringComparison.Ordinal)), StringComparison.Ordinal);
        Assert.Contains("PublisherIdentifier=11111111-2222-3333-4444-555555555555", handler.Requests.First(r => r.Contains("/content?", StringComparison.Ordinal)), StringComparison.Ordinal);

        var records = await api.RecordsAsync(blobs[0].ContentUri, CancellationToken.None);
        Assert.Equal(2, records.Count);
        Assert.Contains("\"Operation\":\"UserLoggedIn\"", records[0], StringComparison.Ordinal);
        Assert.Equal(1, handler.TokenRequests); // One sign-in, reused.
    }

    [Fact]
    public async Task Api_never_sends_its_token_elsewhere()
    {
        var api = Api(new FakeMicrosoft());
        var ex = await Assert.ThrowsAsync<Microsoft365Exception>(() => api.RecordsAsync("https://attacker.example.net/steal", CancellationToken.None));
        Assert.Contains("attacker.example.net", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sign_in_and_permission_errors_say_what_to_fix()
    {
        var bad = new FakeMicrosoft { TokenError = "AADSTS7000215: Invalid client secret provided. Ensure the secret being sent in the request is the client secret value.\r\nTrace ID: x" };
        var ex = await Assert.ThrowsAsync<Microsoft365Exception>(() => Api(bad).SubscriptionsAsync(CancellationToken.None));
        Assert.Equal("AADSTS7000215", ex.Code);
        Assert.Contains("Value, not its Secret ID", ex.Message, StringComparison.Ordinal);

        var noPermission = new FakeMicrosoft { ApiError = ("AF10001", "The permission set (ActivityFeed.Read) sent in the request does not include the expected permission.") };
        ex = await Assert.ThrowsAsync<Microsoft365Exception>(() => Api(noPermission).SubscriptionsAsync(CancellationToken.None));
        Assert.Contains("ActivityFeed.Read", ex.Message, StringComparison.Ordinal);
        Assert.Contains("consent", ex.Message, StringComparison.Ordinal);
    }

    private static ManagementApi Api(FakeMicrosoft handler) =>
        new(new HttpClient(handler), "Commercial", "11111111-2222-3333-4444-555555555555", "99999999-8888-7777-6666-555555555555", "s3cret",
            new Microsoft365Options());

    /// <summary>login.microsoftonline.com and manage.office.com, as far as the client needs them.</summary>
    private sealed class FakeMicrosoft : HttpMessageHandler
    {
        public List<(string Id, string Created)[]> Pages { get; } = [];
        public List<string> Requests { get; } = [];
        public int TokenRequests { get; private set; }
        public string? TokenError { get; init; }
        public (string Code, string Message)? ApiError { get; init; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.ToString();
            Requests.Add(url);
            if (request.RequestUri.Host == "login.microsoftonline.com")
            {
                TokenRequests++;
                return Task.FromResult(TokenError is null
                    ? Json(HttpStatusCode.OK, """{"token_type":"Bearer","expires_in":3599,"access_token":"tok"}""")
                    : Json(HttpStatusCode.Unauthorized, System.Text.Json.JsonSerializer.Serialize(new { error = "invalid_client", error_description = TokenError })));
            }
            Assert.Equal("Bearer tok", request.Headers.Authorization?.ToString());
            if (ApiError is { } e)
            {
                return Task.FromResult(Json(HttpStatusCode.Unauthorized, System.Text.Json.JsonSerializer.Serialize(new { error = new { code = e.Code, message = e.Message } })));
            }
            const string root = "https://manage.office.com/api/v1.0/11111111-2222-3333-4444-555555555555/activity/feed";
            if (url.StartsWith(root + "/subscriptions/list", StringComparison.Ordinal))
            {
                return Task.FromResult(Json(HttpStatusCode.OK, """[{"contentType":"Audit.Exchange","status":"enabled","webhook":null},{"contentType":"Audit.SharePoint","status":"disabled","webhook":null}]"""));
            }
            if (url.StartsWith(root + "/subscriptions/content", StringComparison.Ordinal))
            {
                var page = url.Contains("nextPage=", StringComparison.Ordinal) ? 1 : 0;
                var items = string.Join(",", Pages[page].Select(p =>
                    $$"""{"contentType":"Audit.Exchange","contentId":"{{p.Id}}","contentUri":"{{root}}/audit/{{p.Id}}","contentCreated":"{{p.Created}}","contentExpiration":"2026-12-17T10:00:00.000Z"}"""));
                var response = Json(HttpStatusCode.OK, "[" + items + "]");
                if (page + 1 < Pages.Count)
                {
                    response.Headers.Add("NextPageUri", url + "&nextPage=p2");
                }
                return Task.FromResult(response);
            }
            if (url.StartsWith(root + "/audit/", StringComparison.Ordinal))
            {
                return Task.FromResult(Json(HttpStatusCode.OK, "[" + SignIn + "," + SignInFailed + "]"));
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
