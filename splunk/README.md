# Splunk

> **Lab-tested in part.** On 2026-12-17 a login, an upload, a download and a failed login over FTP, explicit FTPS and SFTP all reached Splunk Enterprise 10.6.2.5 through a Universal Forwarder, and the add-on named the fields: 12 of 12 checks in [`check_splunk.py`](https://github.com/builtbp/bpftpserver/blob/master/tests/siem/check_splunk.py) passed. The server was a lab build of commit `0ed82a1d`; it passed 12 of 12 again on 2026-12-18 with a fresh build of master, commit `8f4be27e`. Both were built on a build machine, not the signed installer customers download. On 2026-12-19 the detection searches in [`searches/detections.spl`](searches/detections.spl) ran against the same kind of lab (a lab build of master, commit `8e437c69`): address banned (4015), brute force against one account, password spray, mass delete, mass download and FTPS or SFTP error each returned the expected rows from real traffic. Running in limited mode (5002) was not triggered, so it is untested. That run found the `bpftp_events` event type named no index, so the searches returned nothing as written; the event type now names `index=bpftpserver`. On 2026-12-19 the packaged add-on with that change was installed on a fresh Splunk Enterprise 10.6.2.5 and the same searches, run as written with no index in front, returned rows (all but limited mode, 5002), and the 12 golden-path checks passed 12 of 12. There are no dashboards in this repository. See [bpftpserver#1900](https://github.com/builtbp/bpftpserver/issues/1900).

## What's here

| Path | What it is | Where it goes |
| --- | --- | --- |
| [`forwarder/inputs.conf`](forwarder/inputs.conf) | Collects the server's Windows Event Log events, as XML | Universal Forwarder on the BulletProof FTP Server machine |
| [`TA-bpftpserver/`](TA-bpftpserver/) | Add-on: field extractions, event types and CIM tags | Search heads (indexers too, if you prefer) |
| [`searches/detections.spl`](searches/detections.spl) | Detection searches, generated from the [Sigma rules](../sigma/) | Saved searches or alerts |

## Requirements

- BulletProof FTP Server with Windows Event Log output (on by default for errors, access-denied events, license problems and failed logins). Turn on **Settings > Logging > Events > Windows Event Log** rows for connections and file activity if you want the file and session searches; they are off by default and can be busy.
- A Splunk index for the events. The forwarder input uses `index = bpftpserver`; create it. If you use another name, change it in `forwarder/inputs.conf` and in the `bpftp_events` event type in `TA-bpftpserver/default/eventtypes.conf`.

## Install

1. On the server, install the Universal Forwarder and put `forwarder/inputs.conf` in an app such as `etc/apps/bpftpserver_inputs/local/`. It reads the Application log with `renderXml = true` and keeps only events from the provider `BulletProof FTP Server`.
2. On your search heads, install the add-on package `TA-bpftpserver-<version>.tgz`: in Splunk Web, **Apps > Manage Apps > Install app from file**, choose the package and restart if asked. Or unpack it into `etc/apps/` (it holds one folder, `TA-bpftpserver`). Build the package from a checkout with `python3 tools/package_splunk_ta.py`; it writes `dist/TA-bpftpserver-<version>.tgz`. It is not on Splunkbase yet.
3. Check: `index=bpftpserver eventtype=bpftp_events | stats count by bpftp_event_id` should list the event IDs you have turned on.

## Package checks

The package is checked with Splunk AppInspect 4.4.1 (`pip install splunk-appinspect==4.4.1`), and CI runs it on every change:

````
python3 tools/package_splunk_ta.py
splunk-appinspect inspect dist/TA-bpftpserver-<version>.tgz
````

On Linux the result is 0 failures, 0 errors and 0 warnings. On Windows two checks (aarch64 compatibility, symlinks) only warn that they need another OS. AppInspect checks the package's structure and configuration, not whether the searches return the right events: the lab tests above do that. The package makes no CIM claim beyond the fields and data models listed here, which is why `app.manifest` names no CIM version.

## Fields

The server writes classic Event Log insertion strings by position. The add-on names them per event ID:

| Field | From | Notes |
| --- | --- | --- |
| `bpftp_event_id` | `EventID` | See the event ID list in the server documentation |
| `bpftp_user` / `user` | position 1 | Account name, or the name the client sent before logging in |
| `bpftp_client_ip` / `src` | position 2 | |
| `bpftp_session` / `session_id` | position 3 | Connection ID; ties events from one session together |
| `bpftp_path` / `object_path` | position 4 | For a rename (3022), also `bpftp_path_from` and `bpftp_path_to` |
| `bpftp_detail` | position 5 | The server's log line for the event; never contains a password |
| `bpftp_reason` / `reason` | position 5 of 2003 | Why a login failed |
| `bpftp_protocol` | position 6 of 2003 | `FTP`, `FTPS` or `SFTP` |
| `bpftp_auth_method` / `authentication_method` | position 7 of 2003 | `password`, `keyboard-interactive` or `publickey` |
| `bpftp_message` | position 1 of 0, 1000, 5002, 6010, 6011 | Service and license messages |
| `bpftp_bytes` / `bytes` | detail of 3002 and 3012 | Size of a finished transfer |
| `action` | event ID | File changes: `created` (upload, new folder), `deleted`, `modified` (rename). Others: `success`, `failure`, `blocked` |
| `status` | event ID | `success` on file changes (CIM Change) |
| `file_path`, `file_name` | position 4 of 3002, 3021, 3022, 3023 | For a rename, the new path. `object_path` keeps the full `old -> new` text |

CIM data models: Authentication (2002, 2003), Change and Endpoint Filesystem (uploads, deletes, renames, new folders) and Data Access (finished downloads).

## Everyday searches

````spl
``` Failed logins by address, last 24 hours ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id=2003
| stats count, dc(bpftp_user) as accounts, values(bpftp_protocol) as protocols by bpftp_client_ip
| sort - count

``` Who logged in, from where ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id=2002
| stats count, latest(_time) as last_login by bpftp_user, bpftp_client_ip
| convert ctime(last_login)

``` Largest downloads by user ```
index=bpftpserver eventtype=bpftp_events bpftp_event_id=3012
| stats sum(bpftp_bytes) as bytes, count as files by bpftp_user
| eval MB=round(bytes/1024/1024, 1) | sort - bytes

``` Everything one session did ```
index=bpftpserver eventtype=bpftp_events bpftp_session="1042"
| sort _time | table _time, bpftp_event_id, bpftp_user, bpftp_path, bpftp_detail

``` Deletes and renames ```
index=bpftpserver eventtype=bpftp_events (bpftp_event_id=3021 OR bpftp_event_id=3022)
| table _time, bpftp_user, bpftp_client_ip, bpftp_event_id, bpftp_path

``` Bans and refused connections ```
index=bpftpserver eventtype=bpftp_access_denied bpftp_event_id>=4010
| stats count by bpftp_event_id, bpftp_client_ip
````

## Admin changes (event 8001), not tested

Event 8001 is written each time an administrator changes a server setting or a user or group account in the console or the service (not with the `bpftpserver_adduser` command-line tool, whose changes are in the admin audit file only), one event per changed value, in the Business and Enterprise editions and the trial (setting **Admin changes**, on by default). A password, key or other secret is `(hidden)` in both values. Reference: [Admin Audit](https://bpftpserver.com/docs/admin/audit).

The add-on does not name the 8001 fields yet. It reads positions 1 to 7 as activity fields, so on an 8001 event `bpftp_client_ip`, `bpftp_session`, `bpftp_path` and `bpftp_detail` (and `src`, `session_id`, `object_path`) hold `Machine`, `Origin`, `Program` and `Page`; ignore them. This search reads the nine values from the XML instead. It has not been run against a live Splunk.

| Position | Field | Meaning |
| --- | --- | --- |
| 1 | `User` | The Windows account that made the change, `DOMAIN\name` (not an FTP account) |
| 2 | `Machine` | The computer it was made on |
| 3 | `Origin` | `local console`, or `remote desktop from` the client's name and address |
| 4 | `Program` | `console` or `service` |
| 5 | `Page` | The settings page, or `User accounts` / `Groups` |
| 6 | `Setting` | `section/key`; for an account the section is the account name |
| 7 | `Action` | `added`, `changed` or `removed` |
| 8 | `OldValue` | The value before; `(none)` when it did not exist, `(hidden)` for a secret |
| 9 | `NewValue` | The value after, shown the same way |

````spl
``` Admin changes: who changed which setting or account ```
index=bpftpserver eventtype="bpftp_events" bpftp_event_id=8001
| spath output=v path=Event.EventData.Data
| eval User=mvindex(v,0), Machine=mvindex(v,1), Origin=mvindex(v,2), Program=mvindex(v,3), Page=mvindex(v,4), Setting=mvindex(v,5), Action=mvindex(v,6), OldValue=mvindex(v,7), NewValue=mvindex(v,8)
| table _time, User, Machine, Origin, Program, Page, Setting, Action, OldValue, NewValue
| sort - _time
````

## When named fields arrive

A future server release adds named Event Log fields (`User`, `ClientIP`, `SessionID` and so on). The provider then carries a `Guid` attribute, which the add-on's patterns already accept, and the positions stay the same, so these extractions keep working. A later add-on version will read the names directly.
