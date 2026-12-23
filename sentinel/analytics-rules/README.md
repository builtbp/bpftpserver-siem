# Analytics rules

> **Tested in Microsoft Sentinel, on 2026-12-21 to 23.** All eleven rules ran on Sentinel's own schedule and raised the alerts they should. The first seven also ran on events of a real server, collected by the Azure Monitor Agent and sent by the server itself. The one for missing heartbeats ran on the heartbeats that a real server sent itself. The other three ran on the schedule with made-up events only. See [What was tested](#what-was-tested).

| File | Alerts on | Severity | Runs every |
| --- | --- | --- | --- |
| [`BPFTPBruteForce.yaml`](BPFTPBruteForce.yaml) | 10 or more failed logins for one account from one address in 5 minutes | High | 5 minutes |
| [`BPFTPPasswordSpray.yaml`](BPFTPPasswordSpray.yaml) | Failed logins for 5 or more accounts from one address in 10 minutes | High | 5 minutes |
| [`BPFTPMassDownload.yaml`](BPFTPMassDownload.yaml) | 100 or more finished downloads by one account in 10 minutes | Medium | 5 minutes |
| [`BPFTPMassDelete.yaml`](BPFTPMassDelete.yaml) | 50 or more deleted files by one account in 10 minutes | Medium | 5 minutes |
| [`BPFTPAddressBanned.yaml`](BPFTPAddressBanned.yaml) | An address that the server banned, or blocked for a time | Medium | 5 minutes |
| [`BPFTPLimitedMode.yaml`](BPFTPLimitedMode.yaml) | A server in limited mode because its license expired | High | 5 minutes |
| [`BPFTPSecureProtocolError.yaml`](BPFTPSecureProtocolError.yaml) | FTPS (TLS) or SFTP (SSH) errors | Low | 1 hour |
| [`BPFTPNewCountry.yaml`](BPFTPNewCountry.yaml) | A login from a country where the account did not log in during the 14 days before | Medium | 1 hour |
| [`BPFTPAdminChangeOutsideHours.yaml`](BPFTPAdminChangeOutsideHours.yaml) | A change to the settings, users or groups of the server outside your working hours | Medium | 5 minutes |
| [`BPFTPLogOutputStopped.yaml`](BPFTPLogOutputStopped.yaml) | A server that could not write one of its logs, lost lines of it, or had some refused by a collector | High | 5 minutes |
| [`BPFTPHeartbeatMissing.yaml`](BPFTPHeartbeatMissing.yaml) | A server whose heartbeats stopped 30 minutes ago | Medium | 5 minutes |

Eight of the files are generated from the [Sigma rules](../../sigma/) by [`build_analytics_rules.py`](../tools/build_analytics_rules.py). The other three are written by hand, because Sigma cannot describe what they look for: a login that is different from the ones before, the time of day where you are, and an event that did not arrive. To change a threshold in your own workspace only, edit `Threshold` in the query of the rule.

Two exceptions come from the Sigma rules too. Refused SSH keys are not counted as failed logins, because an SSH client usually offers all its keys before the password. An address that somebody adds to the list to allow it is not a ban.

The four rules that count do not care about upper and lower case in names: `Anna` and `ANNA` count as one account. The server's own alerts count the same way. An alert about a password spray lists the names in lower case.

## Logins from a new country

This rule compares a login with the earlier logins of the same account on the same server. Microsoft Sentinel itself knows the country of an address. What to know:

- **It needs the logins.** The server does not write them to the Windows Event Log by default. Turn on **User Logged In** under **Settings > Logging > Events > Windows Event Log**. A server that [sends its log itself](../parsers/README.md#events-that-the-server-sent-itself) sends them by default.
- **It is a hint, not a proof.** A person who travels or uses a VPN gives the same alert. The alert shows the new country and the ones that are known for the account.
- **Each new country gives one alert for an account.** It can come again when the account has not logged in from there for 14 days.
- **It stays quiet when it has nothing to compare.** That is the case for the first login of an account, and for an address without a country. Private addresses have none, and neither have hidden ones and a few public ones. If the server sees only the address of a proxy in your network, this rule cannot find anything.
- **Shared accounts are left out.** Many people use `anonymous` and `ftp`, from anywhere. Add the names of your own shared accounts to `Shared` in the query.

## Admin changes outside working hours

This rule needs your working hours. So the [template](../DEPLOY.md#deploy) installs it only if you enter your time zone. To change the hours later, deploy the template again, or edit the first lines of the query of the rule:

````kusto
let TimeZone = 'America/New_York';
let Start = time(08:00);
let End = time(18:00);
// 0 is Sunday, 1 is Monday, 6 is Saturday.
let Days = dynamic([1, 2, 3, 4, 5]);
````

- **The time zone** is a name from [Microsoft's list](https://learn.microsoft.com/kusto/query/timezone). The rule knows when the clocks change. If Microsoft Sentinel does not know the name, for example `Pacific Standard Time`, every change raises an alert that says so.
- **Night shifts** work too. Hours that end before they start go on after midnight, and belong to the day on which they started. The same time twice is a working day of 24 hours, which starts at that time.
- **Holidays** are normal days for this rule.
- **It needs event 8001.** The server writes it in builds later than 2027.0.0.1 BETA, in the Business and Enterprise editions and in the trial.
- **One alert** covers all changes of a Windows account on a server that arrived since the last run, because one save can write many events. It shows their number, the first of them with the values before and after, and from where and with which program they were made. A password is never part of it.
- **Changes through the server's admin API** have the Windows account of the server. `Programs` says who asked for them. If your own scripts do that at night, add `| where Program !startswith 'admin API'` after the line with `EventID == 8001`.

## Is the server still sending events?

The last two rules in the table watch the logs themselves. They need a server build later than 2027.0.0.1 BETA, in the Business or Enterprise edition or in the trial. With other servers they stay quiet.

- **A log output stopped.** The server writes an event when it cannot write one of its logs, and one when the log works again. You get an alert for the first, and for the second only if lines were lost. So a long outage can give two alerts, and one of less than a minute at most one. You also get an alert when the collector of log shipping refuses events. The server says so at most once in 10 minutes. When the Windows Event Log itself fails, the first event cannot arrive. Then only the second one, or the missing heartbeats, tell you. A server that [sends its log itself](../parsers/README.md#events-that-the-server-sent-itself) never sends what the log says about log shipping, so there only the missing heartbeats tell you.
- **The heartbeats stopped.** The server writes a heartbeat to the Windows Event Log every 5 minutes, and log shipping sends one of its own. When none has arrived for 30 minutes, the server is down, its events do not reach Microsoft Sentinel, or somebody turned the heartbeats off. Each silence gives one alert, also when you stop a server on purpose.

You can change the 5 minutes in the server under **Settings > Logging > Log Health**. The rule finds the interval itself and waits for three of them, but at least 30 minutes:

- It needs two heartbeats to start.
- After a change to more than 30 minutes, you get two alerts before the rule knows the new interval.
- It cannot watch a server with an interval of 6 hours or more.

To wait longer than 30 minutes, edit `Silence` in the query of the rule.

## If the server hides names or addresses

The Enterprise edition can [write a hash](../parsers/README.md#hidden-names-addresses-and-paths) in place of user names and addresses, or leave them out. Choose the hash:

- **With hashes the rules find the same**, because the same name or address always has the same hash. The alert shows the hash. Sentinel makes an account entity from it, but no IP entity.
- **Without them, the four rules that count raise no alert.** The rules for brute force and password spraying need the names and the addresses. The rules for mass downloads and mass deletes need the names.
- **The rule for new countries needs the real addresses**, because a hash has no country. The names can be hashes. Then add the hashes of your shared accounts to `Shared`.

Three things are different with hashes too:

- Each server makes its own hashes. So attempts on several servers do not add up.
- An alert about a ban does not say which address it was. The server also hides whether an address was banned or allowed, so an address that somebody adds to allow it raises the same alert. From a server that sends its log itself, an alert about a ban shows the hash, and one about an allowed address does not.
- An alert about an admin change shows a `-` in place of the values before and after.

## Install

The [template](../DEPLOY.md) installs the rules, with the function and the workbook. To install them by hand instead:

1. Install [`BPFTPEvents`](../parsers/README.md#install-bpftpevents) first. Every rule reads from it.
2. In Microsoft Sentinel, open **Analytics**, choose **Create > Scheduled query rule** and copy the values from the file. The files use the format of [Microsoft's own rules](https://github.com/Azure/Azure-Sentinel), which the portal cannot import.
3. The rules for mass downloads, mass deletes and new countries need events that are off by default in the server. Turn on file activity and **User Logged In** under **Settings > Logging > Events > Windows Event Log**. A server that sends its log itself sends them by default.
4. Enter [your working hours](#admin-changes-outside-working-hours) in the first lines of `BPFTPAdminChangeOutsideHours.yaml`, or leave this rule out.

## Late events

Events can arrive late, for example after a server was offline. Microsoft's [usual advice](https://learn.microsoft.com/azure/sentinel/ingestion-delay) is to give each event to the one run in which it arrived. That is right for single events, but it splits a burst that arrives over two runs, and each half can stay under the threshold.

So the rules look back a full day, the one for new countries even 14 days, and use the time an event arrived like this:

- **Rules that count events in a window** alert in the run where the count reaches the threshold. The query counts the events of the window that have arrived, and how many of them had arrived by the run before. If the run before had enough of them already, the rule stays quiet. A burst gives one alert, even if half of it arrives an hour later. More events in the same window do not repeat it.
- **Rules on single events** count each event in the first run that can see it. The rule for admin changes does that too.
- **The rule for new countries** alerts in the run in which the first login from a country arrived.

Sentinel runs a query about five minutes after the time it is scheduled for, but `now()` is still the scheduled time. Events that arrive in those five minutes are left to the next run. Otherwise both runs would count them.

What to know about this:

- Windows are fixed, as in the [Sigma rules](../../sigma/README.md#time-windows). A burst that is split by the end of a window can stay under the threshold, or give two alerts.
- An alert comes 6 to 11 minutes after the event arrived. The rules for FTPS and SFTP errors and for new countries run once an hour, so their alerts can take 66 minutes.
- Sentinel gives an alert the start and end time of the look-back, a whole day or more. The custom details `FirstEvent` and `LastEvent` say when its events happened.
- A long attack gives one alert for each window. Sentinel puts alerts of a rule with the same account, address and server in one incident for five hours. Alerts about bans, limited mode, errors and log outputs share one incident a day. If your workspace is in the Microsoft Defender portal, Defender groups the alerts itself and does not use these settings.
- Events that arrive more than a day late are not counted, except by the rule for new countries. But Azure gives an event that is more than two days old [the time when it arrived](https://learn.microsoft.com/azure/azure-monitor/logs/log-standard-columns#timegenerated-column), so the rules count it as a new one. When a server had no connection for several days, the old events that the agent sends can then raise a false alert. Events that the server [sent itself](../parsers/README.md#events-that-the-server-sent-itself) keep their own time.
- A burst that reaches the threshold while the rule is off does not give an alert later.
- A change to a rule can restart its schedule. An alert from the minutes around the change can then come twice, or not at all. The two rules that run once an hour can repeat an alert of the last hour.
- The query needs to know the schedule. If you change how often a rule runs or how far it looks back, change `Frequency` or `LookBack` in its query too.
- Sentinel leaves out account entities with [names that many computers share](https://learn.microsoft.com/azure/sentinel/entities-reference), such as "admin" and "root". Alerts about logins, downloads, deletes and admin changes show the name as the custom detail `Account` too. Sentinel's [health table](https://learn.microsoft.com/azure/sentinel/health-audit) then calls the run a partial success.
- An alert shows at most 20 accounts, addresses and servers, and five messages, and cuts long names and messages. Sentinel [drops a detail](https://learn.microsoft.com/azure/sentinel/surface-custom-details-in-alerts) that does not fit into 2 KB, and a client can send very long names. The counts are complete. For the rules on single events, the count is the detail `Events`, and for admin changes `Changes`.

## Alerts in the Defender portal

If your workspace is in the [Microsoft Defender portal](https://learn.microsoft.com/azure/sentinel/microsoft-sentinel-defender-portal), as those of many new customers are, the incidents are there on the page **Cases** or **Incidents**. That page can open with the filter **Priority score: 15 - 100**. In our test workspace Defender gave every incident of these rules a score of 2 or less, so the list was empty until the filter was removed. Defender works out the score itself, and it can be different in your workspace.

## Check the rules in your workspace

Try 20 logins with a wrong password, for one account and within one minute. The server blocks your address for a while after the first few, but still logs each attempt. The alert is there 6 to 11 minutes later:

````kusto
SecurityAlert
| where TimeGenerated > ago(1h) and AlertName startswith 'BulletProof FTP Server'
| project TimeGenerated, AlertName, AlertSeverity, Entities
````

## What was tested

In a Microsoft Sentinel workspace, on 2026-12-21 to 23:

- **With a real server.** On 2026-12-22 the Azure Monitor Agent collected the events of a test build on Windows Server 2022, while FTP, FTPS and SFTP clients guessed passwords, downloaded and deleted many files, and sent broken handshakes. Each of the first seven rules raised one alert: for 24 failed logins for 11 accounts, 13 of them for one account, 133 downloads, 62 deletes, a ban, limited mode, and a TLS and an SSH error. A separate count of the events gave the same numbers, with one exception: see the next point. The rules that run every 5 minutes needed 7 to 9 minutes from the first event, and the hourly rule 53 minutes. Two refused SSH keys before a right password raised nothing.
- **The number of events in an alert.** In that run, the alert about the two errors said `Events: 1`, because Sentinel shows equal values once. The rules on single events now give the total. Copies of the changed rules ran in the workspace on the same events, and a fourth copy on 12 refused requests of five kinds. Each alert showed the right number.
- **On Sentinel's schedule.** The rules ran for three hours in two rounds, while made-up events came in, from 5 seconds to 25 minutes late. All 48 alerts that should come came, each of them once, also for bursts that arrived in two parts. Nine bursts and events that should stay quiet did, for example one login short of the threshold.
- **Hostile names.** In three more rounds, clients sent a name of 4,000 characters, and long names full of quotes, Chinese characters or emoji. 40 addresses had a failed handshake in one hour, and 30 were banned at once. All 32 alerts came, and none lost a detail.
- **What an alert shows.** The address and the account arrived as entities, also for `DOMAIN\name` accounts and IPv6 addresses. The server is an entity in the alerts on single events, and a custom detail in the others. `FirstEvent` and `LastEvent` were the times of the events.
- **On real events that were put in by hand.** 2027.0.0.1 BETA wrote 857 events during a test with FTP clients. A newer test build wrote 692 with FTP, FTPS and SFTP clients. The rules raised exactly the alerts that a separate count of the same events gives, each rule at least one.
- **Exceptions.** Twelve refused SSH keys raised no alert, and ten wrong passwords with five refused keys raised one alert that counts ten. An address on the list of allowed addresses raised none.
- **Hidden values.** A temporary rule returned a made-up event with a hash in place of the name and the address. Its alert showed both hashes, with an account entity and without an IP entity.
- **The two rules for the server's own logs, with made-up events.** Copies of both ran on Sentinel's schedule, with the events written into their queries. Eleven events on six servers gave the six alerts that should come, also one that arrived 24 minutes late. A log that works again without a loss gave none, and neither did a heartbeat. The heartbeats of 16 servers gave the 13 alerts that should come in a little more than three hours. Servers that kept sending gave none, also with one heartbeat an hour. On the query engine, 320 runs of the heartbeat rule and 42 of the other gave the same alerts as a separate count. No build that you can download writes these events yet.
- **Logins from a new country, with made-up events only.** A copy of the rule ran on Sentinel's schedule, with the logins written into its query. Eight first logins from a country gave eight alerts, also two countries in one hour, a name in capital letters, and a login that arrived three hours late. Known countries, the first login of an account, private and hidden addresses, `anonymous`, and an account whose last login was 15 days old gave none. On the query engine, 144 hourly runs over the logins of more than 60 accounts gave the same 82 alerts as a separate count.
- **Admin changes outside working hours.** A copy of the rule ran on the schedule too, with made-up changes. Seven of them were after the end of the working day and gave the six alerts that should come, because two were by one account in one run. Two changes before the end gave none, also one that arrived after it. On the query engine, the answer was right for 119,808 times in 13 combinations of time zone, hours and days, around both changes of the clocks. The real server had written 78 admin changes. With a time zone where it was night, the rule found all of them, and with two where it was day, none.
- **Events that a server sends itself, with a script in place of the server.** On 2026-12-22 the rules also ran on made-up records in the table for [log shipping](../DEPLOY.md#without-an-agent-log-shipping). Each of the eleven rules raised the alert that it should. The records of 12 failed logins and 120 downloads were there twice, and the alerts said 12 and 120.
- **Events that a real server sent itself.** On 2026-12-23 a test build sent its log to Azure, while clients guessed passwords, downloaded and deleted many files, and sent broken handshakes. Each of the first seven rules raised one alert, with the numbers of the server's own log: 27 failed logins for 11 accounts, 14 of them for one account, 135 downloads, 62 deletes, a ban, limited mode, and a TLS and an SSH error. The rules that run every 5 minutes needed 8 to 9 minutes from the last event, and the hourly rule 34. After the server was stopped, the rule for missing heartbeats raised one alert, 39 minutes after the last heartbeat.
- **Events that a collector refused (8005).** On 2026-12-23 a copy of the rule for a log output that stopped ran on the schedule, with made-up events. It raised the four alerts that should come: for a refusal, for refusals at two servers in one run, for lost lines, and for a refusal that arrived eight minutes late. A log that worked again without lost lines gave none, and a heartbeat gave none.
- **The attacks that the server finds itself, on the query engine only.** Later builds [raise alerts of their own](../parsers/README.md#alerts-that-the-server-raises-itself). On 2026-12-23 a test build raised one each for a brute force, a password spray, a mass download, a mass delete and failed handshakes. On its log, the rules found the same five. The brute force used one name in upper and lower case: 12 failed logins, but only 9 of them in the same spelling. The rules also raised an alert for 12 failed logins from an address that the server was set not to log. It had written them all the same, but not counted them.
- **One account in upper and lower case.** On 2026-12-23 copies of the four rules that count ran on the schedule, with made-up events. They raised the five alerts that should come: for 11 failed logins of one account in three spellings, for 11 of another one whose second part had a different spelling and arrived nine minutes late, for 5 accounts in 6 spellings, for 105 downloads and for 55 deletes. Four bursts that stayed one below the threshold gave none.
- **After days without a connection, on the query engine only.** The made-up events of four quiet days arrived at once. As records that the server sent itself, they raised no alert, and a real burst among them raised one. With the times that Azure gives to events of the agent, five rules raised a false alert, and four an alert with the wrong time.
- **Speed.** With a million made-up events a day, a query usually took 1 to 4 seconds. The slowest of 63 runs took 22 seconds. The rule for new countries looks back 14 days: with a million logins in that time it took 4 to 8 seconds, and with four million 15.

For every change, [`tests/test_sentinel_rules.py`](../../tests/test_sentinel_rules.py) checks that thresholds, windows, grouping, exceptions, severity and ATT&CK tags are the same as in Sigma, and that the files follow [Microsoft's format](https://learn.microsoft.com/azure/sentinel/isv/sentinel-analytic-rules-creation). It also runs the published queries on a simulated schedule, on the [samples](../../samples/) and on bursts that arrive late, in parts, after days without a connection, or from a server whose clock is ahead. The queries run in [`kql_lite.py`](../tools/kql_lite.py), a small interpreter written for these tests, not a Kusto engine.
