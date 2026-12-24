# Splunk

Send BulletProof FTP Server's Windows events to Splunk with a Universal Forwarder. The add-on gives every value a field name.

> **Tested from start to finish.** For every change to this folder, the **Splunk recipe** check starts with a new Windows Server 2022 machine at GitHub. It installs the build customers can download (2027.0.0.1 BETA), follows steps 2 to 4 below, makes FTP traffic, and runs every search on this page, in the dashboard and in [`searches/detections.spl`](searches/detections.spl). It compares each value and each search result with the Windows log. Splunk Enterprise and the Universal Forwarder are 10.9.0.3.
>
> - The free trial of that build has FTPS and SFTP turned off. Logins, uploads, downloads and failed logins over FTPS and SFTP were tested from 2026-12-17 to 2026-12-19 with lab builds of the server and Splunk 10.6.2.5. On 2026-12-22 version 0.4.0 of the add-on gave the right fields and search results for 898 events of a lab server with FTPS, SFTP and admin changes. They were loaded into Splunk 10.6.2.5 without a forwarder.
> - The test writes some events to the Windows log itself, in the server's format: a banned and an allowed address (4015), refused SSH keys (2003), FTPS and SFTP errors (6001, 6002), an admin change (8001), the state of the server's logs (8002 to 8005) and the server's own alerts (8011 to 8018). It reaches limited mode (5002) by setting the machine's clock past the end of the trial.
> - The two searches for [alerts](#alerts) are tested with made-up logins and admin changes. The test runs the first one for many points in time, and the second one with different time zones, hours and days. On 2026-12-22 both also ran as alerts in Splunk 10.6.2.5, every minute while events came in, and Splunk was stopped for 3 minutes in between. It reported 60 logins from a new country and 11 hours with admin changes, each of them once.
> - Events of other programs in the Application log keep the fields that another add-on gives them. The check has a small stand-in for Splunk's own Add-on for Microsoft Windows, with settings of the same kind.
> - Not tested: Splunk's Add-on for Microsoft Windows itself, indexers that are not also search heads, a heavy forwarder, Splunk Cloud Platform, and the Common Information Model fields and tags against a data model.

| Path | What it is | Where it goes |
| --- | --- | --- |
| [`forwarder/inputs.conf`](forwarder/inputs.conf) | Collects only this server's events, as XML | Universal Forwarder on the FTP server |
| [`TA-bpftpserver/`](TA-bpftpserver/) | Add-on: fields, event types, tags and the [dashboard](#dashboard) | Search heads, and the Splunk that gets the events from the forwarder: your indexers, or a heavy forwarder |
| [`searches/detections.spl`](searches/detections.spl) | The [Sigma rules](../sigma/) as Splunk searches | Saved searches or alerts |
| [`searches/country-and-hours.spl`](searches/country-and-hours.spl) | Two searches for [alerts](#alerts): logins from a new country, and admin changes outside working hours | Alerts |

Builds later than 2027.0.0.1 BETA can do more. Collect the events in one of these ways instead, with the same field names and some more:

- [`https/`](https/): the server sends the events straight to Splunk. Nothing to install on the FTP server. It needs the Enterprise edition or the trial.
- [`json-log/`](json-log/): a Universal Forwarder reads the server's JSON Lines log. Every edition writes this log.
- [`syslog/`](syslog/): the server sends syslog to a collector with Linux. Nothing to install on the FTP server. It needs the Business or Enterprise edition or the trial.

## Set it up

[The Splunk page](https://bpftpserver.com/docs/siem/splunk) on our site has every step.

1. In BulletProof FTP Server open Settings, Logging, Events, and keep "Write to the Windows Event Log" checked. Connections and file activity are off by default. Turn on the rows you want searches for.
2. In Splunk create an index named `bpftpserver`. If you use another name, change it in `forwarder/inputs.conf` and in the `bpftp_events` event type in `TA-bpftpserver/default/eventtypes.conf`. Also turn on receiving on port 9997: **Settings > Forwarding and receiving**.
3. Install the add-on before the first event arrives, because Splunk uses a part of it while it reads the events: **Apps > Manage > Install App From File**. It goes on your search heads, and on your indexers or the heavy forwarder that gets the events. `python3 tools/package_splunk_ta.py` builds the package `dist/TA-bpftpserver-<version>.tgz`. You can also copy the folder `TA-bpftpserver` to `etc/apps/`. It is not on [Splunkbase](SPLUNKBASE.md) yet.
4. On the FTP server install the Universal Forwarder. Put `forwarder/inputs.conf` in an app such as `etc/apps/bpftpserver_inputs/local/`, and this `outputs.conf` next to it, with the name of your Splunk host. Then restart the forwarder.

```ini
[tcpout]
defaultGroup = splunk

[tcpout:splunk]
server = SPLUNK-HOST:9997
```

5. Search `index=bpftpserver eventtype=bpftp_events | stats count by bpftp_event_id`. It lists the Event IDs that have arrived.

## Dashboard

The add-on has a dashboard. In **Search & Reporting > Dashboards** change the filter **This app's** to **All**, and select **BulletProof FTP Server**. Or open `/app/search/bpftpserver` on your Splunk Web address.

![The dashboard in Splunk's light theme: the numbers of logins, failed logins, uploads, downloads and refused connections, a chart of logins and failed logins per half hour, and tables with failed logins by address, a password spray and the bans](screenshots/dashboard-light.png)

![The lower half in the dark theme: a chart of megabytes downloaded by account, and tables with deleted and renamed files, admin changes, and license problems and errors](screenshots/dashboard-dark-2.png)

- The pictures show made-up events in Splunk Enterprise 10.6.2.5. [`screenshots/`](screenshots/) has both halves in both themes.
- **Failed logins** leaves out refused SSH keys: many SFTP clients offer several keys before the right one.
- To change the dashboard, for example to the dark theme, open it, select **Actions > Clone dashboard** and change the copy. A changed original stays as it is when you install a newer version of the add-on.

## Fields

The server writes the values of each event in a fixed order, and the add-on names them.

The events have the source type `bpftpserver:eventlog`. The add-on sets it when an event arrives. An event that arrived before the add-on was there, or before its version 0.6.0, has the source type of other Windows events. It has the `bpftp_` fields and `dest`, and every search on this page finds it. It does not have the other fields below, such as `user` and `src`. If it shows one, Splunk found it in the text of the event, for example in a file name.

| Field | Events | Meaning |
| --- | --- | --- |
| `bpftp_event_id` | All | Event ID |
| `bpftp_user`, `user` | Activity, access-control and error events | Account name, or the name the client sent before it logged in |
| `bpftp_client_ip`, `src` | Same | Client address. Empty for a ban (4015) and some SFTP errors (6002): there it is only in `bpftp_detail`. |
| `bpftp_session`, `session_id` | Same | Connection, such as `[000006]`. The same in every event of one connection. |
| `bpftp_path`, `object_path` | Same | File or folder. For a rename (3022), `old -> new`, also in `bpftp_path_from` and `bpftp_path_to`. |
| `bpftp_detail` | Same, the state of a log (8002 to 8005) and the server's own alerts (8011 to 8018) | The server's log line for the event. It never holds a password. |
| `bpftp_result` | Same | `success`, `denied`, `failure` or `aborted`. None for a notice. |
| `bpftp_bytes`, `bytes` | Finished and aborted transfers (3002, 3003, 3012, 3013) | Size in bytes |
| `file_path`, `file_name` | Uploads, deletes, renames and new folders (3002, 3021, 3022, 3023) | Full path and last part. For a rename, the new name. The path of a deleted folder ends with a `\`. |
| `bpftp_reason`, `reason` | Failed login (2003) | Why the login failed |
| `bpftp_protocol` | Failed login (2003) | `FTP`, `FTPS` or `SFTP` |
| `bpftp_auth_method`, `authentication_method` | Failed login (2003) | `password`, `keyboard-interactive` or `publickey` |
| `bpftp_message` | Messages (1000, 5002, 6010, 6011) | The text |
| `bpftp_admin_user`, `user` | Admin change (8001) | The Windows account that made the change |
| `bpftp_machine`, `bpftp_origin`, `bpftp_program` | Admin change (8001) | Computer, `local console` or the remote desktop client, and `console` or `service` |
| `bpftp_page`, `bpftp_setting` | Admin change (8001) | Settings page, and the setting as `section/key`. For an account, `account/key`. |
| `bpftp_change_action` | Admin change (8001) | `added`, `changed` or `removed` |
| `bpftp_old_value`, `bpftp_new_value` | Admin change (8001) | The value before and after. A secret is `(hidden)`. |
| `bpftp_output`, `bpftp_state` | State of a log (8002 to 8005) | `text`, `json`, `eventlog`, `syslog` or `https`, and `working`, `failed` or `off` |
| `bpftp_written`, `bpftp_waiting`, `bpftp_dropped` | Same | Lines written, waiting and lost since the server started |
| `bpftp_lost`, `bpftp_reason` | A log stopped or works again (8002, 8003), or its collector refused events (8005) | Lines lost this time, and why |
| `bpftp_duration_seconds` | A log stopped or works again (8002, 8003) | For how long |
| `bpftp_version` | Heartbeat (8004) | The server's version |
| `bpftp_user`, `user`, `bpftp_client_ip`, `src` | The server's own alerts (8011 to 8018) | The account and the address that the alert is about. Some alerts have only one of them. |
| `bpftp_count`, `bpftp_minutes`, `bpftp_total_bytes` | Same | How many failed logins, accounts, files or handshakes there were, in how many minutes, and the size of the downloads (8014) |
| `bpftp_since_last` | Same | How many there were since the last alert about the same account or address |
| `bpftp_held_alerts` | Same | Only in an event about alerts that were too many: how many the server held back |
| `bpftp_record_id` | Events that the server sends [itself](https/) | The same for each copy of an event. The searches count it once |
| `action` | All | Changes: `created`, `modified` or `deleted`. Others: `success`, `failure` or `blocked`, and `unknown` for an event without a result. |

Event types and data models: `bpftp_authentication` (Authentication: 2002, 2003), `bpftp_file_change` (Change and Endpoint Filesystem: 3002, 3021, 3022, 3023), `bpftp_admin_change` (Change: 8001), `bpftp_file_read` (Data Access: 3012), `bpftp_security_alert` (Alerts: 8011 to 8018) and `bpftp_access_denied` (4001 to 4016, no data model).

## Everyday searches

````spl
``` Failed logins by address ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id=2003
| dedup bpftp_record_id keepempty=true
| stats count, dc(eval(lower(bpftp_user))) as accounts, values(bpftp_protocol) as protocols by bpftp_client_ip
| sort - count

``` Who logged in, from where ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id=2002
| dedup bpftp_record_id keepempty=true
| stats count, latest(_time) as last_login by bpftp_user, bpftp_client_ip
| convert ctime(last_login)

``` Bytes downloaded by user, aborted downloads included ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id IN (3012, 3013)
| dedup bpftp_record_id keepempty=true
| stats sum(bpftp_bytes) as bytes, count as files by bpftp_user
| eval MB=round(bytes/1024/1024, 1)
| sort - bytes

``` Everything one connection did ```
index=bpftpserver eventtype=bpftp_events bpftp_session="[000006]"
| dedup bpftp_record_id keepempty=true
| sort _time
| table _time, bpftp_event_id, bpftp_user, bpftp_path, bpftp_detail

``` Deletes and renames ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id IN (3021, 3022)
| dedup bpftp_record_id keepempty=true
| table _time, bpftp_user, bpftp_client_ip, bpftp_event_id, bpftp_path

``` Bans and refused connections. A 4015 names the address only in its text: [-address] is banned, [!address] is blocked for a time. 2027.0.0.1 BETA also writes it for an allowed address, [+address]. ```
index=bpftpserver eventtype=bpftp_access_denied bpftp_event_id>=4010
| dedup bpftp_record_id keepempty=true
| table _time, bpftp_event_id, bpftp_client_ip, bpftp_detail

``` Admin changes: who changed what ```
index=bpftpserver eventtype=bpftp_admin_change
| dedup bpftp_record_id keepempty=true
| table _time, bpftp_admin_user, bpftp_origin, bpftp_setting, bpftp_change_action, bpftp_old_value, bpftp_new_value

``` One of the server's logs stopped or lost lines (8002), works again (8003), or its collector refused events (8005) ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id IN (8002, 8003, 8005)
| dedup bpftp_record_id keepempty=true
| table _time, dest, bpftp_event_id, bpftp_output, bpftp_lost, bpftp_detail

``` Alerts that the server raised itself (8011 to 8017), and its test alert (8018) ```
index=bpftpserver eventtype=bpftp_security_alert
| dedup bpftp_record_id keepempty=true
| table _time, dest, bpftp_event_id, bpftp_user, bpftp_client_ip, bpftp_detail

``` Servers without a heartbeat for 15 minutes. Normally there is one every 5 minutes. Search a day or more ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id=8004
| stats latest(_time) as last_heartbeat by dest
| where last_heartbeat < now() - 900
| convert ctime(last_heartbeat)
````

Connection numbers start again when the server restarts, so search for one within a short time range.

A failed login has the name as the client typed it. With `lower()`, the first search counts `admin` and `Admin` as one account.

The line with `dedup` is for a server that sends its events [itself](https/README.md#good-to-know): Splunk can get one twice. It changes nothing for events that come another way.

Events 8001 to 8005 come with builds later than 2027.0.0.1 BETA, in the Business and Enterprise editions and in the trial. The server writes the heartbeat (8004) every 5 minutes. You can change that on **Settings > Logging > Log Health**. Event 8005 comes in the Enterprise edition and in the trial, when the server sends its events to a collector [itself](https/) and the collector refuses some. The server writes it to its other logs only.

Events 8011 to 8018 are alerts that the server raises itself, such as a brute force or a mass download. They come with such a build in the Enterprise edition and in the trial. The limits are on **Settings > Security Options > Alerts**. The alert for admin changes outside working hours (8016) is off until you enter your working days there. A button on the same page sends a test alert (8018).

## Alerts

[`searches/country-and-hours.spl`](searches/country-and-hours.spl) has two searches for alerts: logins from a new country, and admin changes outside your working hours. They are not Sigma rules, because Sigma has no words for them. Make an alert of each:

1. In **Search & Reporting** run one of the searches. The time range is in the search, so the one that you choose next to it does not matter.
2. Select **Save As > Alert**, and enter a title.
3. Fill in these fields, and leave the others as they are:

   | Field | Logins from a new country | Admin changes |
   | --- | --- | --- |
   | **Alert type** | Run every hour | Run on Cron Schedule, `*/5 * * * *` |
   | **Trigger** | For each result | For each result |
   | **Throttle** | On | On |
   | **Suppress results containing field value** | `dest,account,Country` | `dest,bpftp_admin_user,hour` |
   | **Suppress triggering for** | 2 days | 2 days |

4. Select **Add Actions**, for example **Send email** or **Add to Triggered Alerts**, and save.

Both searches find everything of the last day, and Splunk suppresses what it has reported. So you get every alert once, also when Splunk was stopped for a while. An event that arrives more than a day late gives none.

- **An email can say what happened** in its subject. For example, enter `New country: $result.account$ from $result.Country$ on $result.dest$`. The names are those of the columns.
- **Splunk raises alerts for the newest 500 rows** of a run, and leaves out the others.
- **Splunk Free** has [no alerts](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.0/configure-splunk-licenses/about-splunk-free).

### Logins from a new country

The search compares a login with the logins of the same account on the same server in the 14 days before. Splunk has its own list that says which country an address belongs to. What to know:

- **It needs the logins.** The server does not write them to the Windows Event Log by default. Turn on **User Logged In** under **Settings > Logging > Events > Windows Event Log**. They are in the JSON Lines log, in syslog and in what the server sends itself.
- **It is a hint, not a proof.** A person who travels or uses a VPN gives the same alert. Its row shows the new country, all countries of the account, and the addresses.
- **Each new country gives one alert for an account.** It can come again when the account has not logged in from there for 14 days.
- **It stays quiet when it has nothing to compare.** That is the case for the first login of an account, and for an address without a country. Private addresses have none, and neither have hidden ones. If the server sees only the address of a proxy in your network, this search cannot find anything.
- **Shared accounts are left out.** Many people use `anonymous` and `ftp`, from anywhere. Add the names of your own shared accounts to them.

### Admin changes outside working hours

- **Your hours** are in the line with `start`. In `days`, 0 is Sunday, 1 is Monday and 6 is Saturday.
- **The time zone** is that of the Splunk user who owns the alert. Click your name, then **Preferences**, and choose it under **Time zone**. Splunk knows when the clocks change.
- **Night shifts** work too. Hours that end before they start go on after midnight, and belong to the day on which they started. The same time twice is a working day of 24 hours, which starts at that time.
- **Holidays** are normal days.
- **It needs event 8001**, the row **Admin changes** under **Settings > Logging > Events > Windows Event Log**. This row is on by default. The server writes the event in builds later than 2027.0.0.1 BETA, in the Business and Enterprise editions and in the trial.
- **Each alert is one Windows account on one server in one hour.** It comes with the first changes of that hour. To see the later ones too, run the search again. The search for admin changes [above](#everyday-searches) shows the values before and after.
- **Changes through the server's admin API** have the Windows account of the server, and `programs` starts with `admin API`. If your own scripts do that at night, add `NOT bpftp_program="admin API*"` after `eventtype="bpftp_admin_change"`.

## Package checks

Every change runs Splunk AppInspect 4.4.1 on the package, on Linux: no errors, failures or warnings. AppInspect checks the package, not what the searches return.

````
python3 tools/package_splunk_ta.py
splunk-appinspect inspect dist/TA-bpftpserver-<version>.tgz
````
