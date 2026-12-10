# Overview and client reports

## The morning view

For global admins, **Overview** starts with what needs doing across every client. The **client picker** at the top narrows the whole page to one client.

**Needs attention** lists everything that wants a look, worst first. Each item links to where you fix it:
- sources that have gone quiet;
- agents offline or checking in late;
- high or critical alerts in the last 24 hours;
- case notices due within 7 days or overdue;
- Microsoft 365 connection errors, and client secrets expiring within 30 days;
- server-wide problems from **Health**: the event store, ingest, backups, email, cold storage, certificates, GeoIP and threat intel.

When there's nothing to list, it says so in one line.

**Clients** has one row per client, worst first. Every cell links to the details.

| Column | |
|---|---|
| Alerts | Alerts in the last 24 hours (amber when any were high or critical) |
| Cases | Open cases, and how many have a notice due |
| Sources | Sources with events in the last 24 hours, of those seen in the last 8 days (red when one has gone quiet) |
| Agents | Agents online, of those enrolled |
| Microsoft 365 | ok, error, or how soon the client secret expires; – without a connection |
| Failed sign-ins | Failed sign-ins of any kind: Windows, Microsoft 365, authentik, phones |
| Signed in | People who signed in: Windows logons (including network logons such as file shares), Microsoft 365 and authentik. Machine accounts and Windows' built-in service accounts aren't counted. |
| Blocked | Connections a firewall blocked or dropped |
| New sign-in countries | Countries people signed in to Microsoft 365 or authentik from today that weren't seen in the 30 days before |
| Report | Last month's summary (below) |

**Coverage gaps** lists what each client is probably missing:
- no Microsoft 365 connection;
- no firewall logs in 8 days;
- Windows agents but no Windows Security events;
- nothing collected at all;
- no alerts switched on for them.

Clients without gaps aren't listed.

Client logins see the page as before: events, volume, security events and agents for their own tenants.

## Monthly client report

Choose **Report** on a client's row for last month, or pick a client and then a month from **Monthly report…**. It opens as one page laid out for printing; save it as PDF from the browser to send to the client or keep in their file. It covers:

- **At a glance:** events collected, sources reporting, alerts, incident cases, and nights backed up. Backups cover the whole server, so this is the same for every client.
- **Sign-ins:**
  - failed sign-ins;
  - the number of people who signed in;
  - the countries they signed in from;
  - blocked connections.
- **Alerts:** each alert that fired, with its severity, how many times, and when it first and last fired.
- **Incident cases:** cases open at any point in the month, with their status and notice.
- **What was monitored:** each source with its events and the hours it sent events in, plus the Microsoft 365 connection and the collectors.
- **Coverage gaps:** anything not covered yet.

The current month shows as *month in progress*. Producing a report is recorded in the [audit log](audit.md) as `report.client`.
