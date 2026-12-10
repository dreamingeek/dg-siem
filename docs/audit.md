# Audit log and exports

## Audit log

**Administration → Audit log** records who did what in DG SIEM. Only global admins can see it.

| What | Recorded as |
|---|---|
| Signing in and out: password, authenticator code, recovery code, single sign-on, and failed attempts with the email tried and why they failed | `sign-in`, `sign-in-failed`, `sign-out` |
| Searches from the search page and the API: the query, tenants, time range and rows returned | `search` |
| Opening an event's details | `event.view` |
| Opening a dashboard | `dashboard.view` |
| Downloads of search results, alert history or the audit log | `export.search`, `export.alerts`, `export.audit` |
| Changes to users, tenants, agents, alerts, dashboards, packs, drop rules, retention, notifications, single sign-on, threat intel, GeoIP and backups | e.g. `user.create`, `user.grant`, `agent.inputs`, `alert.update`, `settings.retention` |
| People's own account changes: password, two-factor, single sign-on link | `account.*` |
| Admin CLI commands that change something, with the command line | `cli` |

Each entry has the time, who (the user's email, or `cli`), the tenants involved, what it applied to, details and the address the request came from. Behind a reverse proxy, the address is the one the proxy passed on in `X-Forwarded-For`, followed by the proxy's own address.

**Entries can't be changed or deleted.**
- DG SIEM has no way to edit or remove them.
- PostgreSQL refuses `UPDATE` and `DELETE` on the table with a trigger.
- Each entry carries a SHA-256 hash of its own fields and the previous entry's hash. **Check integrity** recomputes the chain and names the first entry that doesn't match, so a change made directly in the database by someone who disabled the trigger still shows up. The hash is included in exports, so a copy you handed over can be checked later.

Entries are kept indefinitely. They're small: a busy admin produces a few hundred a day. They're included in DG SIEM's configuration backups, and a restore replaces them with the backup's copy.

Filter by time, action, person, tenant or text, and use **Export** for CSV or JSON of everything that matches.

## Exports

| From | Where | What you get |
|---|---|---|
| Search results | **Export** on the search page | CSV or JSON of the search as it ran, with the exact time range and tenant. Up to 100,000 rows. A plain events search also gets the action, outcome, addresses, user and the original log line (`raw`). Add `| table …` to choose the columns. |
| Alert history | The links on **Alerts → History** (last 30, 90 or 180 days; one alert or all) | Each time an alert fired: when, which alert and tenant, severity, how many results, repeats, whether the email or ticket went out, and the first matching results |
| Audit log | **Export** on the audit log | The entries matching your filters, with their hashes |

CSV files open directly in Excel. Values from log data that Excel would treat as a formula (starting with `=`, `+`, `-` or `@`) get a leading apostrophe, so a hostile log line can't run anything when the file is opened.

The same downloads are available to scripts with a signed-in session cookie:

```
GET /api/v1/export/search?q=<query>&from=-7d&to=now&tenant=<slug>&format=csv|json
GET /api/v1/export/alerts?from=-30d&to=now&rule=<id>&tenant=<slug>&format=csv|json
GET /api/v1/export/audit?from=-30d&to=now&actor=&action=&tenant=&text=&format=csv|json
```
`from` and `to` take `-15m`, `-24h`, `-7d`, `now` or an ISO time. A search export only covers the tenants the person can see. Alert history and audit exports are for global admins.
