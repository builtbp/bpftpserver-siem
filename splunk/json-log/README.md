# JSON Lines log

Send BulletProof FTP Server's JSON Lines log to Splunk with a Universal Forwarder. The add-on gives the values the same field names as those of the Windows events, so the searches, the dashboard and the detections stay the same.

> **For builds later than 2027.0.0.1 BETA.** That beta does not write this log, and no later build can be downloaded yet. Until then, send the [Windows events](../).
>
> **What is tested.** For every change to this folder, the **Splunk recipe** check starts with a new Windows Server 2022 machine at GitHub and follows steps 2 to 4 below. A script writes the log in the way the server does, renames included, while the forwarder reads it. The check compares every value and every search with the log. Splunk Enterprise and the Universal Forwarder are 10.9.0.3.
>
> - The lines in that check are [samples](../../samples/): made up, in the form of the logs that lab builds of the server wrote. Those logs were read into Splunk 10.6.2.5 on 2026-12-22, without a forwarder, and gave the right values: 3,144 lines, and 1,619 lines of a newer build, with admin changes (8001), limited mode (5002) and hidden values. On 2026-12-23 so did a log of 4,815 lines in which a server reported an outage of one of its outputs (8002, 8003) and its heartbeat (8004).
> - The two searches for [alerts](../README.md#alerts) are tested with Windows events and with [syslog](../syslog/).
> - Not tested: events 8005 and 8011 to 8018 from a real server, a running server on the same machine, indexers that are not also search heads, a heavy forwarder, and Splunk Cloud Platform.

Collect the events in one way only: from this log, [sent by the server itself](../https/), with [syslog](../syslog/), or from the [Windows events](../). A search over two of them would count most events twice.

| Path | What it is | Where it goes |
| --- | --- | --- |
| [`inputs.conf`](inputs.conf) | Collects the log | Universal Forwarder on the FTP server |
| [`../TA-bpftpserver/`](../TA-bpftpserver/) | Add-on: fields, event types, tags and the dashboard | Search heads, and the Splunk that gets the log from the forwarder: your indexers, or a heavy forwarder |

## Set it up

1. In BulletProof FTP Server open Settings, Logging, Settings. Check **Write a JSON Lines log file**, and save. The file is `bpftpserver.jsonl`, in the folder of the text log. It gets the events that are checked under Settings, Logging, Events, **File Logging**. All of them are checked at first.
2. In Splunk create an index named `bpftpserver`, and turn on receiving on port 9997: **Settings > Forwarding and receiving**.
3. Install the add-on before the first line arrives, because Splunk uses a part of it while it reads the log. It goes on your search heads, and on your indexers or the heavy forwarder that gets the log. Step 3 of the [Windows events](../README.md#set-it-up) shows how.
4. On the FTP server install the Universal Forwarder. Put [`inputs.conf`](inputs.conf) in an app such as `etc/apps/bpftpserver_inputs/local/`, and the `outputs.conf` of the [Windows events](../README.md#set-it-up) next to it. If the server keeps its settings or its log in another folder, change the path in `inputs.conf`. Then restart the forwarder.
5. Search `index=bpftpserver sourcetype=bpftpserver:json | stats count by bpftp_log_action`. It lists the kinds of events that have arrived.

Then use the [searches](../README.md#everyday-searches), the [dashboard](../README.md#dashboard), the [detections](../searches/detections.spl) and the [alerts](../README.md#alerts) of the Windows events.

## Good to know

- **Commands are left out.** Splunk does not index the commands of the clients and the answers of the server, which are most of the log. To keep them, create `local/transforms.conf` in the add-on's folder, on the Splunk that gets the log from the forwarder:

  ```ini
  [bpftp_protocol_lines]
  FORMAT = indexQueue
  ```

- **Events without an Event ID**, such as the start of the server, are not in `eventtype=bpftp_events`. This search has them: `index=bpftpserver sourcetype=bpftpserver:json bpftp_log_action=* NOT bpftp_event_id=*`.
- **A line that is not complete**, for example after a power failure, has no fields. This search has them: `index=bpftpserver sourcetype=bpftpserver:json NOT bpftp_log_action=*`.
- **Hidden values.** The Enterprise edition can write a hash in place of a user name, an address or a path (Settings, Logging, Events, **Rules for Each Output**). It arrives in the same field, as `hash:` and the hash. The searches and detections still work, because the same name always has the same hash.
- **Old logs.** The forwarder also sends what is in the log when it starts, and old log files that are not compressed. Each event keeps its own time. If you install the forwarder again, it sends them again, and Splunk then has those events twice.
- **Size.** In the lab log, an event took about 40 percent less space than the same event from Windows.

## Field names

| In the log | In Splunk |
| --- | --- |
| `time` | `_time` |
| `action` | `bpftp_log_action`. The field `action` has a word of the Common Information Model, as for the Windows events |
| `event_id` | `bpftp_event_id`. The numbers are those of the [Windows events](https://bpftpserver.com/docs/siem/splunk#field-reference). None if the event has no number |
| `category` | `bpftp_category` |
| `level` | `bpftp_level` |
| `result` | `bpftp_result` |
| `session` | `bpftp_session`, `session_id` |
| `protocol` | `bpftp_protocol`, for every event of a connection |
| `user` | `bpftp_user`, `user` |
| `logged_in` | `bpftp_logged_in`, only when it is `true` |
| `anonymous` | `bpftp_anonymous`, only when it is `true` |
| `group` | `bpftp_group` |
| `client_ip` | `bpftp_client_ip`, `src` |
| `client_port` | `bpftp_client_port` |
| `client_host` | `bpftp_client_host` |
| `auth_method` | `bpftp_auth_method`, `authentication_method` |
| `command` | `bpftp_command` |
| `path` | `bpftp_path`, `object_path`, and `file_path` and `file_name` as for the Windows events |
| `target_path` | The new name of a renamed file: `bpftp_path_to`, `file_path`, and the last part of `bpftp_path`, which is `old -> new` |
| `bytes` | `bpftp_bytes`, `bytes` |
| `duration_ms` | `bpftp_duration_ms` |
| `reason` | `bpftp_reason`, and `reason` for a failed login |
| `message` | `bpftp_detail`. `bpftp_message` for 5002, 6010 and 6011. Some texts start with a word such as `LOGIN-ERROR:`, which Windows does not have |
| `data` | For an admin change, the state of a log and an alert of the server, the [fields of the Windows events](../README.md#fields). An admin change by the admin API also has `bpftp_api_user` and `bpftp_api_from`, which are in `bpftp_program` in Windows. Event 8005 also has `bpftp_refused`, the number of refused events, which is only in the text in Windows. A ban (4015) also has `bpftp_banned_address`, and `bpftp_banned_by`: `server` or `admin` |

A value that the server does not know has no field. For a value that a later build adds, use `json_extract(_raw, "name")` in a search.
