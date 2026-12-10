# Incident cases

A case is the record of one security incident at one client, from detection to close. It holds:
- what happened;
- what you did and when;
- the evidence;
- whether the people affected had to be notified.

It's what a client's examiner or insurer will ask for. SEC Regulation S-P, for example, requires an incident response program and notice to affected individuals within 30 days of becoming aware of unauthorized access to their information.

Cases are under **Cases** in the menu, for global admins only. Clients' own logins don't see them.

## Opening a case

You can open a case in four places:
- **Cases → Open a case**: pick the client, then give a title, severity, when you became aware, and what's known so far.
- **Alert history**: open an alert and choose **Add to a case**, either a new case or an open one for the same client. The alert's details and results are copied into the case.
- **Search**: after running a search, choose **Add to a case**. DG SIEM runs the search again for that client only and keeps its first 200 rows with the case. **Run it again** on the case reruns it later.
- **An event's details**: choose **Add to a case** to keep that event, with all its fields and the raw line.

Evidence is a snapshot. It stays with the case after the events age out of retention or the alert leaves the 180-day history.

## Working a case

The timeline lists everything newest first:
- your notes;
- attached evidence;
- every change to the case's details, such as *Status: Open → Contained*.

Entries can't be edited or removed, and every action is also in the [audit log](audit.md) (`case.*`).

Details on the right:

| Field | |
|---|---|
| Status | Open, Investigating, Contained, Closed |
| Became aware | Starts the 30-day notice clock. Defaults to when the case was opened; set it to when you or the client actually learned of it. |
| Customer information accessed or used without authorization? | Yes, No, or Not determined yet |
| Notice required? / Notice sent | While notice may be required and hasn't been sent, the case shows the due date, 30 days after becoming aware. It turns amber in the last week and red once overdue. The case list shows the same. |
| Summary, Resolution | What happened and what was affected; the cause, what was done and what changed |

Deciding whether notice is required is a legal question for the client and their counsel. The case records the answer and the dates.

## The report

**Report** opens the case as one page laid out for printing. Use the browser's print dialog to save it as a PDF and send it to the client. It contains:
- the facts and the notification answers;
- the summary and resolution;
- the full timeline in order, with each search's query, time range and results, each alert's results, and each event's fields and raw line.

Producing a report is recorded in the audit log.

When a client is offboarded, their export includes `cases.json` (every case with its timeline and evidence) and a report for each case under `cases/`. Deleting the tenant deletes its cases. See [audit.md](audit.md#client-offboarding).
