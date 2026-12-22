# Parsers

> **Not yet run in Microsoft Sentinel.** These are drafts, checked offline only. [What is checked](#what-is-checked) says what that covers, and [Check in a live workspace](#check-in-a-live-workspace) says what is left.

| File | What it returns |
| --- | --- |
| [`BPFTPEvents.kql`](BPFTPEvents.kql) | Every BulletProof FTP Server event, with one column per value |
| [`vimAuthenticationBuiltBPBulletProofFTPServer.yaml`](vimAuthenticationBuiltBPBulletProofFTPServer.yaml)<br>[`ASimAuthenticationBuiltBPBulletProofFTPServer.yaml`](ASimAuthenticationBuiltBPBulletProofFTPServer.yaml) | Logins, failed logins and logoffs in the ASIM [Authentication schema](https://aka.ms/ASimAuthenticationDoc), version 1.0.0 |
| [`vimFileEventBuiltBPBulletProofFTPServer.yaml`](vimFileEventBuiltBPBulletProofFTPServer.yaml)<br>[`ASimFileEventBuiltBPBulletProofFTPServer.yaml`](ASimFileEventBuiltBPBulletProofFTPServer.yaml) | Uploads, downloads, deletes, renames and new folders in the ASIM [File Event schema](https://aka.ms/ASimFileEventDoc), version 1.0.0 |

Most people need only `BPFTPEvents`. ASIM is Microsoft Sentinel's common set of field names. Add the ASIM parsers if you use rules, workbooks or hunting queries that are written for ASIM, so that they include your FTP server.

The `vim` parsers take filter parameters and the `ASim` parsers do not. ASIM needs both. The `ASim` files are generated from the `vim` files by [`build_asim_parsers.py`](../tools/build_asim_parsers.py).

## Before you start

1. The events must arrive in the `Event` table. Install the Azure Monitor Agent on the FTP server and create a data collection rule with a **Windows Event Logs** data source. Choose **Custom** and enter:

   ````
   Application!*[System[Provider[@Name='BulletProof FTP Server']]]
   ````

2. Failed logins, refused requests and errors are on by default in the server. Logins, logoffs and file activity are off. Turn on the ones you want under **Settings > Logging > Events > Windows Event Log**.

## Install BPFTPEvents

The [template](../DEPLOY.md) installs all the parsers, with the rules and the workbook. The steps here do it by hand.

In the workspace, open **Logs**, paste the contents of [`BPFTPEvents.kql`](BPFTPEvents.kql) and choose **Save > Save as function**. The name is `BPFTPEvents` and it has no parameters. A new function can take 10 to 15 minutes before queries can use it. Then try it:

````kusto
BPFTPEvents
| where TimeGenerated > ago(24h) and EventID == 2003
| summarize Attempts = count() by ClientIP, User, Protocol
| order by Attempts desc
````

## Install the ASIM parsers

1. Save the `ParserQuery` of each of the four files as a function. The function name is `ParserName`, and the parameters are the ones under `ParserParams`, in the same order.
2. If your workspace does not have Microsoft's custom unifying parsers yet, [deploy the empty ones](https://aka.ms/ASimDeployEmptyCustomUnifyingParsers).
3. Add one line to the `union` in each of these functions, with a comma before it:

   | Function | Line to add |
   | --- | --- |
   | `Im_AuthenticationCustom` | `vimAuthenticationBuiltBPBulletProofFTPServer(starttime=starttime, endtime=endtime, username_has_any=username_has_any, targetappname_has_any=targetappname_has_any, srcipaddr_has_any_prefix=srcipaddr_has_any_prefix, srchostname_has_any=srchostname_has_any, eventtype_in=eventtype_in, eventresultdetails_in=eventresultdetails_in, eventresult=eventresult, disabled=false, pack=pack)` |
   | `ASim_AuthenticationCustom` | `ASimAuthenticationBuiltBPBulletProofFTPServer(disabled=false, pack=pack)` |
   | `Im_FileEventCustom` | `vimFileEventBuiltBPBulletProofFTPServer(starttime=starttime, endtime=endtime, eventtype_in=eventtype_in, srcipaddr_has_any_prefix=srcipaddr_has_any_prefix, actorusername_has_any=actorusername_has_any, targetfilepath_has_any=targetfilepath_has_any, srcfilepath_has_any=srcfilepath_has_any, hashes_has_any=hashes_has_any, dvchostname_has_any=dvchostname_has_any, disabled=false, pack=pack)` |
   | `ASim_FileEventCustom` | `ASimFileEventBuiltBPBulletProofFTPServer(disabled=false, pack=pack)` |

The `Notes` in each `vim` file say how events map to ASIM, and which events are left out.

## What is checked

[`tests/test_sentinel_parsers.py`](../../tests/test_sentinel_parsers.py) runs the published queries on the [samples](../../samples/) and on hand-written events. It covers every form a `<Data>` element can arrive in, every reason the server writes for a failed login, every filter parameter, and the field names, types and values that ASIM asks for. The queries run in [`kql_lite.py`](../tools/kql_lite.py), a small interpreter written for these tests. It is not a Kusto engine.

The queries were also checked with Microsoft's KQL language service (`@kusto/language-service-next` 12.4.1), which reports unknown names, wrong types and syntax errors. It found none.

## Check in a live workspace

These points cannot be proved offline. Turn on every event in the server first, then log in, fail a login, and upload, download, rename and delete a file over FTP and SFTP.

1. **Events arrive in the form we expect.** Look at one event of each kind:

   ````kusto
   Event
   | where EventLog == 'Application' and Source == 'BulletProof FTP Server'
   | summarize arg_max(TimeGenerated, EventData) by EventID
   ````

2. **Every value lands in its column.** Compare this with the event on the server. No event should be called "Event" and a number, and `Detail` should not be empty except for event 8001:

   ````kusto
   BPFTPEvents
   | summarize Events = count(), arg_max(TimeGenerated, *) by EventID, Activity
   ````

3. **The parsers meet the ASIM schema.** [Deploy Microsoft's ASIM tester](https://aka.ms/ASimTestingTools), then run both tests on all four parsers. A `vim` parser needs `()` after its name. Expect no errors:

   ````kusto
   ASimAuthenticationBuiltBPBulletProofFTPServer | getschema | invoke ASimSchemaTester('Authentication')
   ````

   ````kusto
   ASimAuthenticationBuiltBPBulletProofFTPServer | limit 1000 | invoke ASimDataTester('Authentication')
   ````

   For the two file parsers, use `'FileEvent'`.

4. **ASIM finds the parsers.** Each of these should return rows:

   ````kusto
   _Im_Authentication(starttime=ago(1d), endtime=now(), eventresult='Failure') | where EventVendor == 'BuiltBP'
   ````

   ````kusto
   _Im_FileEvent(starttime=ago(1d), endtime=now(), eventtype_in=dynamic(['FileCreated'])) | where EventVendor == 'BuiltBP'
   ````

5. **How late events arrive.** The analytics rules allow for a delay, so check the real one:

   ````kusto
   BPFTPEvents
   | where TimeGenerated > ago(7d)
   | extend DelaySeconds = (IngestionTime - TimeGenerated) / 1s
   | summarize percentiles(DelaySeconds, 50, 95, 99), max(DelaySeconds) by Computer
   ````

Microsoft keeps the list of vendor and product names that ASIM parsers may use. "BuiltBP" and "BulletProof FTP Server" are not on it yet, so ask for them before offering these parsers to Microsoft's repository.
