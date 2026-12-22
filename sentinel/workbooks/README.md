# Workbook

> **Partly tested in Microsoft Sentinel, on 2026-12-21.** Every query gives the right numbers there. Nobody has looked at the workbook in the portal yet. See [What was tested](#what-was-tested).

[`BulletProofFTPServer.json`](BulletProofFTPServer.json) shows what happened on your FTP servers. Pick a time range at the top, and one server, several or all.

| Section | What it shows | Logged by default |
| --- | --- | --- |
| Totals | One number for each kind of event below | |
| Logins | Failed logins by address and account | Yes |
| | Successful logins by account and address | No |
| Files | Uploads and downloads over time (files and bytes), activity by account, the latest deletes | No |
| Refused and banned | Refused and banned addresses, denied file requests | Yes |
| Server | Errors and warnings | Yes |
| | Admin changes: who changed which setting, with the old and the new value | Yes, in builds later than 2027.0.0.1 BETA, in the Business and Enterprise editions and in the trial |

To see the events that are not logged by default, turn them on in the server under **Settings > Logging > Events > Windows Event Log**. A section without events says which setting it needs.

Each table shows up to 100 rows: the highest counts, or the latest events.

## Install

The [template](../DEPLOY.md) installs the workbook, with the function and the rules. To install it by hand instead:

1. Install [`BPFTPEvents`](../parsers/README.md#install-bpftpevents) first. Every query reads from it.
2. In Microsoft Sentinel, open **Threat management > Workbooks**, choose **Add workbook** and then **Edit**.
3. Open the **Advanced Editor** (`</>`), replace the text on the **Gallery Template** tab with the contents of the file, choose **Apply** and save the workbook.

## What was tested

In a Microsoft Sentinel workspace, on 2026-12-21:

- The queries of all 12 tiles, tables and charts gave the right numbers, for all servers, for one, for two, and for a server without events. They ran on 857 events that 2027.0.0.1 BETA wrote for FTP clients, on 692 that a newer test build wrote for FTP, FTPS and SFTP clients, and on a few made-up ones. Each result was compared with a separate count of the same events.
- The [template](../DEPLOY.md) installs the workbook.

Not tested yet:

- The workbook in the portal: how it looks in the light and the dark theme, and the pickers.
- Events that the Azure Monitor Agent collected. For the test above, the events were written into `BPFTPEvents` as a table.

For every change, [`tests/test_sentinel_workbook.py`](../../tests/test_sentinel_workbook.py) runs every query offline: without events, with a few, with more than a table can show, and on the [samples](../../samples/). It also checks that every part follows the time range and the server picker, that tables and charts name columns that their query returns, and that an empty part says why it is empty. The queries run in [`kql_lite.py`](../tools/kql_lite.py), a small interpreter written for these tests, not a Kusto engine.
