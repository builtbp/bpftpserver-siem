# Splunk

Send BulletProof FTP Server's Windows events to Splunk with a Universal Forwarder. The add-on gives every value a field name.

> **Tested from start to finish.** For every change to this folder, the **Splunk recipe** check starts with a new Windows Server 2022 machine at GitHub. It installs the build customers can download (2027.0.0.1 BETA), follows steps 2 to 4 below, makes FTP traffic, and runs every search on this page, in the dashboard and in [`searches/detections.spl`](searches/detections.spl). It compares each value and each search result with the Windows log. Splunk Enterprise and the Universal Forwarder are 10.9.0.3.
>
> - The free trial of that build has FTPS and SFTP turned off. Logins, uploads, downloads and failed logins over FTPS and SFTP were tested from 2026-12-17 to 2026-12-19 with lab builds of the server and Splunk 10.6.2.5. On 2026-12-22 version 0.4.0 of the add-on gave the right fields and search results for 898 events of a lab server with FTPS, SFTP and admin changes. They were loaded into Splunk 10.6.2.5 without a forwarder.
> - The test writes some events to the Windows log itself, in the server's format: a banned and an allowed address (4015), refused SSH keys (2003), FTPS and SFTP errors (6001, 6002), an admin change (8001) and the state of the server's logs (8002 to 8004). It reaches limited mode (5002) by setting the machine's clock past the end of the trial.
> - Not tested: Splunk Cloud Platform, and the Common Information Model fields and tags against a data model.

| Path | What it is | Where it goes |
| --- | --- | --- |
| [`forwarder/inputs.conf`](forwarder/inputs.conf) | Collects only this server's events, as XML | Universal Forwarder on the FTP server |
| [`TA-bpftpserver/`](TA-bpftpserver/) | Add-on: fields, event types, tags and the [dashboard](#dashboard) | Search heads |
| [`searches/detections.spl`](searches/detections.spl) | The [Sigma rules](../sigma/) as Splunk searches | Saved searches or alerts |

Builds later than 2027.0.0.1 BETA can also write a JSON Lines log and send syslog. To collect one of those instead, with the same field names and some more, see [`json-log/`](json-log/) and [`syslog/`](syslog/). Syslog needs nothing installed on the FTP server.

## Set it up

[The Splunk page](https://bpftpserver.com/docs/siem/splunk) on our site has every step.

1. In BulletProof FTP Server open Settings, Logging, Events, and keep "Write to the Windows Event Log" checked. Connections and file activity are off by default. Turn on the rows you want searches for.
2. In Splunk create an index named `bpftpserver`. If you use another name, change it in `forwarder/inputs.conf` and in the `bpftp_events` event type in `TA-bpftpserver/default/eventtypes.conf`. Also turn on receiving on port 9997: **Settings > Forwarding and receiving**.
3. On the FTP server install the Universal Forwarder. Put `forwarder/inputs.conf` in an app such as `etc/apps/bpftpserver_inputs/local/`, and this `outputs.conf` next to it, with the name of your Splunk host. Then restart the forwarder.

```ini
[tcpout]
defaultGroup = splunk

[tcpout:splunk]
server = SPLUNK-HOST:9997
```

4. On your search heads install the add-on: **Apps > Manage > Install App From File**. `python3 tools/package_splunk_ta.py` builds the package `dist/TA-bpftpserver-<version>.tgz`. You can also copy the folder `TA-bpftpserver` to `etc/apps/`. It is not on [Splunkbase](SPLUNKBASE.md) yet.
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

| Field | Events | Meaning |
| --- | --- | --- |
| `bpftp_event_id` | All | Event ID |
| `bpftp_user`, `user` | Activity, access-control and error events | Account name, or the name the client sent before it logged in |
| `bpftp_client_ip`, `src` | Same | Client address. Empty for a ban (4015) and most SFTP errors (6002): there it is only in `bpftp_detail`. |
| `bpftp_session`, `session_id` | Same | Connection, such as `[000006]`. The same in every event of one connection. |
| `bpftp_path`, `object_path` | Same | File or folder. For a rename (3022), `old -> new`, also in `bpftp_path_from` and `bpftp_path_to`. |
| `bpftp_detail` | Same, and the state of a log (8002, 8003, 8004) | The server's log line for the event. It never holds a password. |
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
| `bpftp_output`, `bpftp_state` | State of a log (8002, 8003, 8004) | `text`, `json`, `eventlog` or `syslog`, and `working` or `failed` |
| `bpftp_written`, `bpftp_waiting`, `bpftp_dropped` | Same | Lines written, waiting and lost since the server started |
| `bpftp_lost`, `bpftp_duration_seconds`, `bpftp_reason` | A log stopped or works again (8002, 8003) | Lines lost this time, for how long, and why |
| `bpftp_version` | Heartbeat (8004) | The server's version |
| `action` | All | Changes: `created`, `modified` or `deleted`. Others: `success`, `failure` or `blocked`, and `unknown` for an event without a result. |

Event types and data models: `bpftp_authentication` (Authentication: 2002, 2003), `bpftp_file_change` (Change and Endpoint Filesystem: 3002, 3021, 3022, 3023), `bpftp_admin_change` (Change: 8001), `bpftp_file_read` (Data Access: 3012) and `bpftp_access_denied` (4001 to 4016, no data model).

## Everyday searches

````spl
``` Failed logins by address ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id=2003
| stats count, dc(bpftp_user) as accounts, values(bpftp_protocol) as protocols by bpftp_client_ip
| sort - count

``` Who logged in, from where ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id=2002
| stats count, latest(_time) as last_login by bpftp_user, bpftp_client_ip
| convert ctime(last_login)

``` Bytes downloaded by user, aborted downloads included ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id IN (3012, 3013)
| stats sum(bpftp_bytes) as bytes, count as files by bpftp_user
| eval MB=round(bytes/1024/1024, 1)
| sort - bytes

``` Everything one connection did ```
index=bpftpserver eventtype=bpftp_events bpftp_session="[000006]"
| sort _time
| table _time, bpftp_event_id, bpftp_user, bpftp_path, bpftp_detail

``` Deletes and renames ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id IN (3021, 3022)
| table _time, bpftp_user, bpftp_client_ip, bpftp_event_id, bpftp_path

``` Bans and refused connections. A 4015 names the address only in its text: [-address] is banned, [+address] is allowed. ```
index=bpftpserver eventtype=bpftp_access_denied bpftp_event_id>=4010
| table _time, bpftp_event_id, bpftp_client_ip, bpftp_detail

``` Admin changes: who changed what ```
index=bpftpserver eventtype=bpftp_admin_change
| table _time, bpftp_admin_user, bpftp_origin, bpftp_setting, bpftp_change_action, bpftp_old_value, bpftp_new_value

``` One of the server's logs stopped or lost lines (8002), or works again (8003) ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id IN (8002, 8003)
| table _time, dest, bpftp_event_id, bpftp_output, bpftp_lost, bpftp_detail

``` Servers without a heartbeat for 15 minutes. Normally there is one every 5 minutes. Search a day or more ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id=8004
| stats latest(_time) as last_heartbeat by dest
| where last_heartbeat < now() - 900
| convert ctime(last_heartbeat)
````

Connection numbers start again when the server restarts, so search for one within a short time range.

Events 8001 to 8004 come with builds later than 2027.0.0.1 BETA, in the Business and Enterprise editions and in the trial. The server writes the heartbeat (8004) every 5 minutes. You can change that on **Settings > Logging > Log Health**.

## Package checks

Every change runs Splunk AppInspect 4.4.1 on the package, on Linux: no errors, failures or warnings. AppInspect checks the package, not what the searches return.

````
python3 tools/package_splunk_ta.py
splunk-appinspect inspect dist/TA-bpftpserver-<version>.tgz
````
