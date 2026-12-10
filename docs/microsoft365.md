# Microsoft 365 and Entra ID

DG SIEM can collect a client's Microsoft 365 unified audit log straight from Microsoft's cloud. No agent is involved. The server reads the [Office 365 Management Activity API](https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-reference) every 5 minutes for each connected organization and stores the records as that tenant's events.

| Collect | Content type | Dataset |
|---|---|---|
| Entra ID: sign-ins, failed sign-ins, user, group, role and app changes | `Audit.AzureActiveDirectory` | `m365.entra` |
| Exchange: inbox rules, forwarding, mailbox permissions, admin cmdlets, mailbox access | `Audit.Exchange` | `m365.exchange` |
| SharePoint and OneDrive: file access, downloads, uploads, sharing | `Audit.SharePoint` | `m365.sharepoint` |
| Everything else: Teams, Power BI, Purview, Defender alerts, Forms… | `Audit.General` | `m365.teams`, `m365.<workload>` |
| Data loss prevention matches (off by default) | `DLP.All` | `m365.dlp` |

Entra ID sign-ins in this feed are interactive sign-ins as the unified audit log records them. Non-interactive and service-principal sign-ins are only in Entra ID's own sign-in logs, which need Entra ID P1 and aren't collected.

## Set up

### 1. In the client's Entra ID

1. Sign in to [entra.microsoft.com](https://entra.microsoft.com) as an admin of the client's organization. Go to **App registrations → New registration**. Name it `DG SIEM`, choose single tenant, and leave the redirect URI empty.
2. Go to **API permissions → Add a permission → Office 365 Management APIs → Application permissions**. Add `ActivityFeed.Read`, and `ActivityFeed.ReadDlp` if you'll collect DLP. Then click **Grant admin consent for …**.
3. Go to **Certificates & secrets → New client secret**. Copy the secret's **Value** (not its Secret ID) before leaving the page, and note when it expires (24 months at most).
4. From the app's **Overview**, note the **Application (client) ID** and **Directory (tenant) ID**.
5. Check that auditing is on in [Microsoft Purview](https://purview.microsoft.com) → **Audit**. It's on by default for most organizations. If it's off, turning it on takes a few hours to apply.

**One app for all clients.** You can instead register one multi-tenant app in your own organization and have each client's admin consent to it. In that case every connection uses the same application ID and secret, with each client's directory ID.

### 2. In DG SIEM

1. Open **Administration → Microsoft 365**.
2. Choose the tenant and name the organization (for example its primary domain). Enter the directory ID, application ID, secret and its expiry date.
3. Pick what to collect, then click **Test sign-in**. If something is wrong, the message says what to fix: a wrong or expired secret, a missing permission or consent, or a wrong ID.
4. Click **Add and collect**.

DG SIEM starts the subscriptions it needs. Microsoft says the first content can take **up to 12 hours** to appear after a subscription starts; after that, activity usually arrives within an hour. If the subscriptions already existed (another tool started them), DG SIEM also reads back the last 7 days.

### 3. Dashboards and alerts

Open **Integrations → Microsoft 365**, install it and turn it on for the tenant. This adds:
- two dashboards: *Microsoft 365 sign-ins* and *Microsoft 365 activity*;
- alerts, which start switched off:
  - repeated failed sign-ins (password spraying);
  - sign-in from an unusual country (edit the country list first);
  - inbox rule or mailbox forwarding;
  - admin role assigned;
  - app granted access (consent phishing);
  - many files downloaded;
  - no audit records for a day.

The server needs outbound HTTPS to `login.microsoftonline.com` and `manage.office.com` (`manage-gcc.office.com` for GCC; `login.microsoftonline.us` with `manage.office365.us` or `manage.protection.apps.mil` for GCC High and DoD).

## Status and upkeep

The page shows, for each organization:
- when it was last collected;
- the last error, if any;
- how many records have been collected;
- a reminder from 30 days before the client secret expires.

To replace an expiring secret, create a new one in Entra ID, then **Edit** the connection and paste it in. Leaving the secret box blank keeps the saved one. **Collect now** runs a pass straight away.

The client secret is encrypted with the server's data protection keys, the same way as the SMTP password and SSO secret.

Removing a connection stops collection. Events already collected stay until retention removes them. Deleting a tenant (offboarding) removes its connections.

Collection resumes where it left off after a restart or an outage. Microsoft keeps content for 7 days, so an outage longer than that loses the oldest records. While the event store isn't accepting events, collection waits and retries rather than skipping ahead.

## Searching

`event.action` is the record's `Operation`. `user` is the user principal name, and `src` is the client address, with GeoIP (`country`, `org`). The organization's name is `host`. Other fields:

| Field | |
|---|---|
| `m365.workload`, `m365.record_type`, `m365.user_type`, `m365.result_status`, `m365.object_id`, `m365.id` | Common to every record |
| `m365.logon_error`, `m365.error_number`, `m365.request_type`, `user_agent.original`, `os.name`, `user_agent.name` | Sign-ins |
| `m365.target`, `m365.role`, `m365.modified_properties`, `m365.application_id` | Directory changes |
| `m365.parameters`, `m365.forward_to`, `m365.mailbox`, `m365.logon_type`, `m365.client_info`, `email.subject` | Exchange |
| `file.name`, `file.extension`, `url.original`, `m365.site_url`, `m365.target` | SharePoint and OneDrive |
| `m365.dlp.policy`, `m365.dlp.rule`, `m365.dlp.severity` | DLP |

```
dataset=m365.entra action=UserLoginFailed | stats count() by user, src, country, m365.logon_error | sort -count
dataset=m365.exchange m365.forward_to=* | table @timestamp, user, action, m365.forward_to
dataset=m365.entra action="Add member to role." | table @timestamp, user, m365.target, m365.role
dataset=m365.sharepoint action=FileDownloaded user=jdoe@example.com | stats count() by file.name
```

The full record is kept in `raw`.
