# Workbook

> **Tested in Microsoft Sentinel, on 2026-12-21 to 23**, also with events of a real server: collected by the Azure Monitor Agent, and sent by the server itself. See [What was tested](#what-was-tested).

[`BulletProofFTPServer.json`](BulletProofFTPServer.json) shows what happened on your FTP servers. Pick a time range at the top, and one server, several or all.

| Section | What it shows | Logged by default |
| --- | --- | --- |
| Totals | One number for each kind of event below | |
| Logins | Failed logins by address and account | Yes |
| | Successful logins by account and address | No |
| Files | Uploads and downloads over time (files and bytes), activity by account, the latest deletes | No |
| Refused and banned | Refused and banned addresses, denied file requests | Yes |
| Server | Errors and warnings | Yes |
| | Log outputs: the latest report about the text log, the JSON log, the Windows Event Log and syslog | Yes, in builds later than 2027.0.0.1 BETA, in the Business and Enterprise editions and in the trial |
| | Admin changes: who changed which setting, with the old and the new value | Yes, in builds later than 2027.0.0.1 BETA, in the Business and Enterprise editions and in the trial |

To see the events that are not logged by default, turn them on in the server under **Settings > Logging > Events > Windows Event Log**. A section without events says which setting it needs. A server that [sends its log itself](../DEPLOY.md#without-an-agent-log-shipping) uses the list **File Logging** there, and sends all of these events by default.

Each table shows up to 100 rows: the highest counts, or the latest events.

The server reports when a log output stops, and when it works again. It does not report that you switched an output off or restarted the server. So an output that is shown as failed can work again by now: look at the time of its latest report. About the Windows Event Log there is a report every 5 minutes. If the latest one is much older, the server is down, or its events do not reach Microsoft Sentinel. You can change the 5 minutes, or turn these reports off, under **Settings > Logging > Log Health**.

The workbook is under **Microsoft Sentinel > Threat management > Workbooks > My workbooks**, in the Azure portal and in the Microsoft Defender portal. In the Azure portal you can also open it from the resource group of your workspace, where its type is **Azure Workbook**.

## Install

The [template](../DEPLOY.md) installs the workbook, with the function and the rules. To install it by hand instead:

1. Install [`BPFTPEvents`](../parsers/README.md#install-bpftpevents) first. Every query reads from it.
2. In Microsoft Sentinel, open **Threat management > Workbooks**, choose **Add workbook** and then **Edit**.
3. Open the **Advanced Editor** (`</>`), replace the text on the **Gallery Template** tab with the contents of the file, choose **Apply** and save the workbook.

## What was tested

In a Microsoft Sentinel workspace, on 2026-12-21 to 23:

- The queries of 12 of the 13 tiles, tables and charts gave the right numbers, for all servers, for one, for two, and for a server without events. They ran on 857 events that 2027.0.0.1 BETA wrote for FTP clients, on 692 that a newer test build wrote for FTP, FTPS and SFTP clients, and on a few made-up ones. Each result was compared with a separate count of the same events.
- The same check gave the right numbers for the events that the Azure Monitor Agent collected from a test build on Windows Server 2022: the 898 of the test, and one that the server's setup had written.
- For 1,608 events that a test build [sent itself](../DEPLOY.md#without-an-agent-log-shipping), all 13 gave the same rows as the tests in this repository.
- The 12 were looked at in the Azure portal with the light theme, and in the Microsoft Defender portal with the dark theme. Every tile, table and chart was there. Both pickers were tried in the Azure portal.
- The 13th, the table of log outputs, gave the right rows for made-up events, and was looked at with such events in the Azure portal. No build that you can download writes these events yet.
- The [template](../DEPLOY.md) installs the workbook.

For every change, [`tests/test_sentinel_workbook.py`](../../tests/test_sentinel_workbook.py) runs every query offline: without events, with a few, with more than a table can show, and on the [samples](../../samples/). It also checks that every part follows the time range and the server picker, that tables and charts name columns that their query returns, and that an empty part says why it is empty. The queries run in [`kql_lite.py`](../tools/kql_lite.py), a small interpreter written for these tests, not a Kusto engine.
