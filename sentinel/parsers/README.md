# Parsers

> **Tested in Microsoft Sentinel, on 2026-12-21 and 22**, also with events that the Azure Monitor Agent collected from a real server. See [What was tested](#what-was-tested).

| File | What it returns |
| --- | --- |
| [`BPFTPEvents.kql`](BPFTPEvents.kql) | Every BulletProof FTP Server event, with one column per value |
| [`vimAuthenticationBuiltBPBulletProofFTPServer.yaml`](vimAuthenticationBuiltBPBulletProofFTPServer.yaml)<br>[`ASimAuthenticationBuiltBPBulletProofFTPServer.yaml`](ASimAuthenticationBuiltBPBulletProofFTPServer.yaml) | Logins, failed logins and logoffs in the ASIM [Authentication schema](https://aka.ms/ASimAuthenticationDoc), version 1.0.0 |
| [`vimFileEventBuiltBPBulletProofFTPServer.yaml`](vimFileEventBuiltBPBulletProofFTPServer.yaml)<br>[`ASimFileEventBuiltBPBulletProofFTPServer.yaml`](ASimFileEventBuiltBPBulletProofFTPServer.yaml) | Uploads, downloads, deletes, renames and new folders in the ASIM [File Event schema](https://aka.ms/ASimFileEventDoc), version 1.0.0 |

Most people need only `BPFTPEvents`. ASIM is Microsoft Sentinel's common set of field names. Add the ASIM parsers if you use rules, workbooks or hunting queries that are written for ASIM, so that they include your FTP server.

The `vim` parsers take filter parameters and the `ASim` parsers do not. ASIM needs both. The `ASim` files are generated from the `vim` files by [`build_asim_parsers.py`](../tools/build_asim_parsers.py).

## Before you start

1. The events must arrive in the `Event` table. Install the Azure Monitor Agent on the FTP server; a server outside Azure must be connected to [Azure Arc](https://learn.microsoft.com/azure/azure-arc/servers/overview) first. Then add the server to the data collection rule that the [template](../DEPLOY.md#collect-the-events-of-your-servers) creates. Or create a rule of your own, with a **Windows Event Logs** data source. Choose **Custom** and enter:

   ````
   Application!*[System[Provider[@Name='BulletProof FTP Server']]]
   ````

2. Failed logins, refused requests and errors are on by default in the server. Logins, logoffs and file activity are off. Turn on the ones you want under **Settings > Logging > Events > Windows Event Log**.

## Install BPFTPEvents

The [template](../DEPLOY.md) installs all the parsers, with the rules and the workbook. The steps here do it by hand. Do not do both: with two functions of the same name, every query that uses the name fails.

In the workspace, open **Logs**, paste the contents of [`BPFTPEvents.kql`](BPFTPEvents.kql) and choose **Save > Save as function**. The name is `BPFTPEvents` and it has no parameters. Then try it. If the name is not known yet, wait a minute:

````kusto
BPFTPEvents
| where TimeGenerated > ago(24h) and EventID == 2003
| summarize Attempts = count() by ClientIP, User, Protocol
| order by Attempts desc
````

## Install the ASIM parsers

1. Save the `ParserQuery` of each of the four files as a function. The function name is `ParserName`, and the parameters are the ones under `ParserParams`, in the same order.
2. Microsoft's custom unifying parsers are the place for parsers of your own. If your workspace has none yet, [deploy the empty ones](https://aka.ms/ASimDeployEmptyCustomUnifyingParsers). Do not deploy them again later: that replaces the ones you have with empty ones.
3. Add one line to the `union` in each of these functions, with a comma before it:

   | Function | Line to add |
   | --- | --- |
   | `Im_AuthenticationCustom` | `vimAuthenticationBuiltBPBulletProofFTPServer(starttime=starttime, endtime=endtime, username_has_any=username_has_any, targetappname_has_any=targetappname_has_any, srcipaddr_has_any_prefix=srcipaddr_has_any_prefix, srchostname_has_any=srchostname_has_any, eventtype_in=eventtype_in, eventresultdetails_in=eventresultdetails_in, eventresult=eventresult, disabled=false, pack=pack)` |
   | `ASim_AuthenticationCustom` | `ASimAuthenticationBuiltBPBulletProofFTPServer(disabled=false, pack=pack)` |
   | `Im_FileEventCustom` | `vimFileEventBuiltBPBulletProofFTPServer(starttime=starttime, endtime=endtime, eventtype_in=eventtype_in, srcipaddr_has_any_prefix=srcipaddr_has_any_prefix, actorusername_has_any=actorusername_has_any, targetfilepath_has_any=targetfilepath_has_any, srcfilepath_has_any=srcfilepath_has_any, hashes_has_any=hashes_has_any, dvchostname_has_any=dvchostname_has_any, disabled=false, pack=pack)` |
   | `ASim_FileEventCustom` | `ASimFileEventBuiltBPBulletProofFTPServer(disabled=false, pack=pack)` |

4. Try them:

   ````kusto
   _Im_Authentication(starttime=ago(1d), eventresult='Failure') | where EventVendor == 'BuiltBP'
   ````

   ````kusto
   _Im_FileEvent(starttime=ago(1d), eventtype_in=dynamic(['FileCreated'])) | where EventVendor == 'BuiltBP'
   ````

   Microsoft's functions can add warnings about parsers of other products that your workspace does not have. They do not change the answer.

The `Notes` in each `vim` file say how events map to ASIM, and which events are left out.

## Hidden names, addresses and paths

The Enterprise edition can hide user names, client addresses and paths in the Windows Event Log. This needs a server build later than 2027.0.0.1 BETA, and you turn it on under **Settings > Logging > Events > Rules for Each Output**. The server then writes a hash (`hash:` and 32 digits), or nothing. The same value always gets the same hash, but each server makes its own.

| Hidden | In `BPFTPEvents` | In the ASIM parsers |
| --- | --- | --- |
| User name | The hash is in `User` | The hash is in `TargetUsername` or `ActorUsername` |
| Address | The hash is in `ClientIP` | `SrcIpAddr` is empty, because it is for addresses only. The hash is in `SrcDvcId`, with `Other` as `SrcDvcIdType` |
| Path | The hash is in `FilePath` | The hash is in `TargetFilePath` and `SrcFilePath`, without a file name and a path type |

The server also leaves out the texts that can hold such a value. So with hidden paths, the ASIM parser cannot tell a removed folder from a deleted file, or a refused FTP upload from a refused delete.

The [notes on the analytics rules](../analytics-rules/README.md#if-the-server-hides-names-or-addresses) say what this means for alerts.

## Check the events of your own server

Turn on every event, then log in, fail a login, and upload, download, rename and delete a file. This shows the newest event of each kind, with its values in their columns:

````kusto
BPFTPEvents
| summarize Events = count(), arg_max(TimeGenerated, *) by EventID, Activity
````

If a value is missing, compare it with the text that arrived, and [tell us](https://github.com/builtbp/bpftpserver-siem/issues). Replace real names and addresses first:

````kusto
Event
| where EventLog == 'Application' and Source == 'BulletProof FTP Server'
| summarize arg_max(TimeGenerated, EventData) by EventID
````

The column `RenderedDescription`, the event as a sentence, can be empty after the server was updated. It comes back when the agent restarts. The values are there all the time, and nothing in this repository reads that column.

## What was tested

In a Microsoft Sentinel workspace, on 2026-12-21 and 22:

- **With the Azure Monitor Agent.** It collected 898 events that a test build newer than 2027.0.0.1 BETA wrote on Windows Server 2022, for FTP, FTPS and SFTP clients and for changes of settings. `BPFTPEvents` gave the same values as the event in the Windows log for each of them, with and without value names. `_Im_Authentication` and `_Im_FileEvent` returned their logins and files.
- **With events that were put in by hand.** `BPFTPEvents` put every value in the right column. This was checked with 857 events that 2027.0.0.1 BETA wrote for FTP clients, with 692 that a newer test build wrote for FTP, FTPS and SFTP clients, and with made-up events of every kind, with and without value names. The real events are logins, failed logins, refused SSH keys, uploads, downloads, renames, deletes, refused requests, a ban, FTPS and SFTP errors, and limited mode. The events about log outputs (8002 to 8004) are made up: no build that you can download writes them yet.
- **With hidden values.** These events are made up too: no build that you can download hides values yet. They cover every kind of event and every reason for a failed login, with each combination of kept, hashed and left out names, addresses and paths. The ASIM parsers gave the records that follow from the server's source, and had no errors in Microsoft's tests.
- The four ASIM parsers have no errors in Microsoft's [ASIM tests](https://aka.ms/ASimTestingTools) for the schema and the data.
- Each filter parameter returns the same events as a filter on the full result.
- `_Im_Authentication`, `_ASim_Authentication`, `_Im_FileEvent` and `_ASim_FileEvent` return the server's events, with the lines above added to the custom parsers.

For every change, [`tests/test_sentinel_parsers.py`](../../tests/test_sentinel_parsers.py) also runs the published queries on the [samples](../../samples/) and on made-up events. It uses [`kql_lite.py`](../tools/kql_lite.py), a small interpreter written for these tests, not a Kusto engine.
