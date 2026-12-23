# Parsers

> **Tested in Microsoft Sentinel, on 2026-12-21 to 23**, also with events of a real server: collected by the Azure Monitor Agent, and sent by the server itself. See [What was tested](#what-was-tested).

| File | What it returns |
| --- | --- |
| [`BPFTPEvents.kql`](BPFTPEvents.kql) | Every BulletProof FTP Server event, with one column per value. It reads the Windows events, and the ones that the server [sent itself](#events-that-the-server-sent-itself) |
| [`vimAuthenticationBuiltBPBulletProofFTPServer.yaml`](vimAuthenticationBuiltBPBulletProofFTPServer.yaml)<br>[`ASimAuthenticationBuiltBPBulletProofFTPServer.yaml`](ASimAuthenticationBuiltBPBulletProofFTPServer.yaml) | Logins, failed logins and logoffs in the ASIM [Authentication schema](https://aka.ms/ASimAuthenticationDoc), version 1.0.0 |
| [`vimFileEventBuiltBPBulletProofFTPServer.yaml`](vimFileEventBuiltBPBulletProofFTPServer.yaml)<br>[`ASimFileEventBuiltBPBulletProofFTPServer.yaml`](ASimFileEventBuiltBPBulletProofFTPServer.yaml) | Uploads, downloads, deletes, renames and new folders in the ASIM [File Event schema](https://aka.ms/ASimFileEventDoc), version 1.0.0 |
| The four files whose names end in `LogShipping` | The same as the four above, for events that the server [sent itself](#events-that-the-server-sent-itself) |

Most people need only `BPFTPEvents`. ASIM is Microsoft Sentinel's common set of field names. Add the ASIM parsers if you use rules, workbooks or hunting queries that are written for ASIM, so that they include your FTP server.

The `vim` parsers take filter parameters and the `ASim` parsers do not. ASIM needs both. The `ASim` files are generated from the `vim` files by [`build_asim_parsers.py`](../tools/build_asim_parsers.py).

## Before you start

1. The events must arrive in the `Event` table. (There is [another way](../DEPLOY.md#without-an-agent-log-shipping), without an agent, for later builds of the server.) Install the Azure Monitor Agent on the FTP server; a server outside Azure must be connected to [Azure Arc](https://learn.microsoft.com/azure/azure-arc/servers/overview) first. Then add the server to the data collection rule that the [template](../DEPLOY.md#collect-the-events-of-your-servers) creates. Or create a rule of your own, with a **Windows Event Logs** data source. Choose **Custom** and enter:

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

1. Save the `ParserQuery` of each of the four files as a function. The function name is `ParserName`, and the parameters are the ones under `ParserParams`, in the same order. If you use log shipping, do the same with the four `LogShipping` files. They need the table `BPFTPServer_CL`.
2. Microsoft's custom unifying parsers are the place for parsers of your own. If your workspace has none yet, [deploy the empty ones](https://aka.ms/ASimDeployEmptyCustomUnifyingParsers). Do not deploy them again later: that replaces the ones you have with empty ones.
3. Add one line to the `union` in each of these functions, with a comma before it:

   | Function | Line to add |
   | --- | --- |
   | `Im_AuthenticationCustom` | `vimAuthenticationBuiltBPBulletProofFTPServer(starttime=starttime, endtime=endtime, username_has_any=username_has_any, targetappname_has_any=targetappname_has_any, srcipaddr_has_any_prefix=srcipaddr_has_any_prefix, srchostname_has_any=srchostname_has_any, eventtype_in=eventtype_in, eventresultdetails_in=eventresultdetails_in, eventresult=eventresult, disabled=false, pack=pack)` |
   | `ASim_AuthenticationCustom` | `ASimAuthenticationBuiltBPBulletProofFTPServer(disabled=false, pack=pack)` |
   | `Im_FileEventCustom` | `vimFileEventBuiltBPBulletProofFTPServer(starttime=starttime, endtime=endtime, eventtype_in=eventtype_in, srcipaddr_has_any_prefix=srcipaddr_has_any_prefix, actorusername_has_any=actorusername_has_any, targetfilepath_has_any=targetfilepath_has_any, srcfilepath_has_any=srcfilepath_has_any, hashes_has_any=hashes_has_any, dvchostname_has_any=dvchostname_has_any, disabled=false, pack=pack)` |
   | `ASim_FileEventCustom` | `ASimFileEventBuiltBPBulletProofFTPServer(disabled=false, pack=pack)` |

   If you use log shipping, add each line a second time, with `LogShipping` at the end of the name, for example `ASimFileEventBuiltBPBulletProofFTPServerLogShipping(disabled=false, pack=pack)`.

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

## Events that the server sent itself

> **Tested with a real server, on 2026-12-23.** It was a test build: see [What was tested](#what-was-tested). Log shipping needs the Enterprise edition or the trial, in a server build later than 2027.0.0.1 BETA. No build that you can download has it yet.

With [log shipping](../DEPLOY.md#without-an-agent-log-shipping), the events are in the table `BPFTPServer_CL`. It has a column for each field of the server's JSON log, with the same name. Only `time` is called `event_time` there, because Azure allows no column with the name `time`. `BPFTPEvents` returns these events in the same columns as the Windows events, so the rules, the workbook and your searches need no change. A few things are different:

| | Windows events | Sent by the server |
| --- | --- | --- |
| Which events, under **Settings > Logging > Events** in the server | The list **Windows Event Log**. Logins and file activity are off by default | The list **File Logging**. Everything is on by default |
| `Protocol` | Only for a failed login | For every event of a client |
| `ClientIP`, when the server banned an IPv6 client (4015) | Empty. The server bans the network of the client, and the event names only that | The address of the client |
| `RenderedDescription` | The event as a sentence | The line in the server's own log |
| A line break or another control character in a value | Written as text, for example `\x0A` | The character itself |
| A `%` before a digit or another `%` | With a space after it | Without the space |
| Event 1000, for example when the server could not start | Yes | No |
| What the server's log says about log shipping itself (8002, 8003 and 8005) | Yes | No |
| The heartbeat (8004) | The one of the Windows Event Log | The one of log shipping |
| The test event from the settings page (8006) | No | Yes |

- **An event can arrive twice.** When the server gets no answer, it sends the event again. `BPFTPEvents` leaves out the second copy. The ASIM parsers return both, because [Microsoft's rules](https://learn.microsoft.com/azure/sentinel/normalization-develop-parsers) for such a parser forbid it to remove records. Both copies have the same `EventOriginalUid`.
- **An event can arrive late.** When it is more than two days old, Azure puts the time of its arrival into `TimeGenerated`. The column `event_time` of the table keeps its own time, and `BPFTPEvents` returns that one. So the clock of the server has to be right. The ASIM parsers have the own time of an event in `EventStartTime`. A time range that you choose in the portal or in the workbook goes by the arrival.
- **Many events need a filter.** To find second copies, `BPFTPEvents` has to compare all the events that it reads. With millions of them, filter by time, `EventID` or `Computer` first. In a test with five million made-up events, a search in one day took 3 to 7 seconds, and a count over all of them 2 to 15. A search for one user without a time took 29 seconds, and a list of the newest 100 without a time failed.

## Alerts that the server raises itself

> **Tested with the log of a real server, on 2026-12-23.** It was a test build: see [What was tested](#what-was-tested). No build that you can download raises these alerts yet.

Server builds later than 2027.0.0.1 BETA watch their own log, in the Enterprise edition and in the trial. When there are too many failed logins, downloads or deletes in a short time, the server writes a security alert. You choose the alerts and their limits under **Settings > Security Options > Alerts**. An alert is an event like the others:

| Event ID | Alert |
| --- | --- |
| 8011 | Brute force against one account |
| 8012 | Password spray |
| 8013 | The server has banned an address |
| 8014 | Mass download |
| 8015 | Mass delete |
| 8016 | An admin change outside the working hours that are set on that page |
| 8017 | Many failed TLS or SSH handshakes |
| 8018 | A test alert, sent with the button on that page |

`Detail` is the alert as a sentence. `User` and `ClientIP` say whom it is about, and `Bytes` is the size of a mass download. Four columns are only for these events:

| Column | Meaning |
| --- | --- |
| `Count` | How many events raised the alert: failed logins (8011), different accounts (8012), files (8014 and 8015) or failed handshakes (8017) |
| `Minutes` | The minutes in which they came |
| `SinceLast` | How many there were since the last alert of this kind about the same account or address. Empty for the first one |
| `HeldAlerts` | The server raises at most 10 alerts of one kind in 10 minutes. One more event then says here how many others there were |

This search shows the latest ones:

````kusto
BPFTPEvents
| where TimeGenerated > ago(1d) and EventID between (8011 .. 8017)
| project TimeGenerated, Computer, Activity, User, ClientIP, Count, Minutes, Detail
| order by TimeGenerated desc
````

The [analytics rules](../analytics-rules/README.md) do not use these alerts. They count the failed logins, downloads and deletes themselves, so an attack does not raise two alerts in Microsoft Sentinel. The server can count more than they can:

- **Downloads and deletes that it does not log.** In the Windows Event Log they are off by default. If you leave them off, use the search above to find a mass download or a mass delete.
- **All addresses of an IPv6 network together.** The rules count each address by itself. An attacker with a whole network can change the address each time. Then look for 8011 and 8012 with the search above.

The rules do not know the accounts and addresses that you enter on that page under **Not Counted**. They count them too.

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

In a Microsoft Sentinel workspace, on 2026-12-21 to 23:

- **With the Azure Monitor Agent.** It collected 898 events that a test build newer than 2027.0.0.1 BETA wrote on Windows Server 2022, for FTP, FTPS and SFTP clients and for changes of settings. `BPFTPEvents` gave the same values as the event in the Windows log for each of them, with and without value names. `_Im_Authentication` and `_Im_FileEvent` returned their logins and files.
- **With events that were put in by hand.** `BPFTPEvents` put every value in the right column. This was checked with 857 events that 2027.0.0.1 BETA wrote for FTP clients, with 692 that a newer test build wrote for FTP, FTPS and SFTP clients, and with made-up events of every kind, with and without value names. The real events are logins, failed logins, refused SSH keys, uploads, downloads, renames, deletes, refused requests, a ban, FTPS and SFTP errors, and limited mode. The events about log outputs (8002 to 8004) are made up: no build that you can download writes them yet.
- **With hidden values.** These events are made up too: no build that you can download hides values yet. They cover every kind of event and every reason for a failed login, with each combination of kept, hashed and left out names, addresses and paths. The ASIM parsers gave the records that follow from the server's source, and had no errors in Microsoft's tests.
- The four ASIM parsers have no errors in Microsoft's [ASIM tests](https://aka.ms/ASimTestingTools) for the schema and the data.
- Each filter parameter returns the same events as a filter on the full result.
- `_Im_Authentication`, `_ASim_Authentication`, `_Im_FileEvent` and `_ASim_FileEvent` return the server's events, with the lines above added to the custom parsers.

The events that a server sends itself were tested with a real server, and with a script that sent made-up records in the same way:

- **A real server.** A test build sent 1,608 events of 26 kinds, for FTP, FTPS and SFTP clients. `BPFTPEvents` and the ASIM parsers gave the same values for them as the tests in this repository: 150,399 values were compared. A login, an upload, a download and a login with a wrong password were there for each protocol.
- **Odd values, with the script.** More than 1,000 records arrived. The table had every value as it was sent, also with accents, quotes, line breaks and a text of 70,000 characters. Only numbers above 9,007,199,254,740,992 lose their last digits. `BPFTPEvents` and the ASIM parsers gave the same values for them as the tests in this repository.
- **Copies.** 217 records were sent twice. The table had both copies, and `BPFTPEvents` returned each one once.
- **A late event.** One record was three days old when it was sent. The table had the time of its arrival, and `BPFTPEvents` returned its own time.

More was tested on Microsoft's query engine alone, with rows that were written into the query:

- **The same traffic, both ways.** A test build had logged 680 events in its JSON log and in the Windows log. `BPFTPEvents` gave the same values for 679 of them. The other one has a line break in a user name (see the table above).
- **Hidden values.** 2,106 made-up events, with each combination of kept, hashed and left out names, addresses and paths, gave the values that follow from the server's source. So did the events that a test build had logged with hashes in place of these values.
- **Copies.** 217 events that arrived as 426 copies gave the same result as without copies.
- **The server's own alerts.** A test build raised 23 alerts, of all eight kinds, and banned an IPv4 address. `BPFTPEvents` put every value of its JSON log in the right column: 72,298 values of 1,954 events. `SinceLast` was in none of them, because that takes a second alert about the same account or address. So this column was tested with made-up events only, and so were the alerts in the Windows Event Log: all eight kinds, in ten forms, with names and addresses kept, hashed and left out.
- **The address of a ban, for a server that sends its log itself.** 13 made-up entries of the ban list gave the right `ClientIP`: for IPv4 and IPv6 clients, a network, several ranges, an address that is allowed, and a hidden address.
- **Late events.** 145 made-up events with 240 arrivals, up to eight days late, gave the same as the tests in this repository: their own times, and each late event once.
- **The ASIM parsers** for these events have no errors in Microsoft's tests. For the [samples](../../samples/) they return the same as the ones for Windows events, and in addition the protocol, the port and the host name of the client.

For every change, [`tests/test_sentinel_parsers.py`](../../tests/test_sentinel_parsers.py) also runs the published queries on the [samples](../../samples/) and on made-up events. It uses [`kql_lite.py`](../tools/kql_lite.py), a small interpreter written for these tests, not a Kusto engine.
