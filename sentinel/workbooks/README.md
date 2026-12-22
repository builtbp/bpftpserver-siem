# Workbook

> **Not yet run in Microsoft Sentinel.** This is a draft, checked offline only. [What is checked](#what-is-checked) says what that covers, and [Check in a live workspace](#check-in-a-live-workspace) says what is left.

[`BulletProofFTPServer.json`](BulletProofFTPServer.json) shows what happened on your FTP servers. Pick a time range at the top, and one server, several or all.

| Section | What it shows | Logged by default |
| --- | --- | --- |
| Totals | One number for each kind of event below | |
| Logins | Failed logins by address and account | Yes |
| | Successful logins by account and address | No |
| Files | Uploads and downloads over time (files and bytes), activity by account, the latest deletes | No |
| Refused and banned | Refused and banned addresses, denied file requests | Yes |
| Server | Errors and warnings | Yes |
| | Admin changes: who changed which setting, with the old and the new value | Yes, in the Business and Enterprise editions and in the trial |

To see the events that are not logged by default, turn them on in the server under **Settings > Logging > Events > Windows Event Log**. A section without events says which setting it needs.

Each table shows up to 100 rows: the highest counts, or the latest events.

## Install

The [template](../DEPLOY.md) installs the workbook, with the function and rules. To install it by hand:

1. Install [`BPFTPEvents`](../parsers/README.md#install-bpftpevents) first. Every query reads from it.
2. In Microsoft Sentinel, open **Threat management > Workbooks**, choose **Add workbook** and then **Edit**.
3. Open the **Advanced Editor** (`</>`), replace the text on the **Gallery Template** tab with the contents of the file, choose **Apply** and save the workbook.

## What is checked

[`tests/test_sentinel_workbook.py`](../../tests/test_sentinel_workbook.py) runs every query offline: without events, with a few, with more than a table can show, and on the [samples](../../samples/). It also checks that every part follows the time range and the server picker, that tables and charts name columns that their query returns, and that an empty part says why it is empty.

The queries run in [`kql_lite.py`](../tools/kql_lite.py), a small interpreter written for these tests. It is not a Kusto engine. The queries were also checked with Microsoft's KQL language service (`@kusto/language-service-next` 12.4.1), which found no errors, and the file with Microsoft's [workbook schema](https://github.com/microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json).

## Check in a live workspace

These points cannot be proved offline.

1. **Every part loads.** Open the workbook for the last 24 hours. Each part should show data or its own message about missing events, and no part should show an error.
2. **The numbers are right.** Compare the totals with this query:

   ````kusto
   BPFTPEvents
   | where TimeGenerated > ago(24h)
   | summarize Events = count() by EventID, Activity
   | order by EventID asc
   ````

3. **The pickers work.** Choose one server, then two, then all, and a time range of one hour and of 30 days.
4. **It is easy to read.** Look at the charts in the light and the dark theme. Failed logins and downloads should be orange, successful logins and uploads blue.
