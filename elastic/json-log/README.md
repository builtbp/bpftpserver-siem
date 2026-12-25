# JSON Lines log

Send BulletProof FTP Server's JSON Lines log to Elasticsearch with Filebeat. A pipeline in Elasticsearch gives the values their names in the [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs), such as `user.name`, `source.ip` and `file.path`.

> **For builds later than 2027.0.0.1 BETA.** That beta does not write this log, and no later build can be downloaded yet. Until then, send the [Windows events with Winlogbeat](../).
>
> **What is tested.** For every change to this folder, the **Elastic recipe** check starts with a new Windows Server 2022 machine at GitHub and follows steps 2 to 6 below. A script writes the log in the way the server does, renames included, while Filebeat reads it. The check compares every value and every search with the log. Filebeat and Elasticsearch are 9.6.0.
>
> - The lines in that check are [samples](../../samples/): made up, in the form of the logs that lab builds of the server wrote. Those logs went through the same settings and pipeline too, and arrived without a wrong value: 3,140 lines on 2026-12-21, and 1,619 lines of a newer build on 2026-12-22, with admin changes (8001), limited mode (5002) and hidden values. On 2026-12-23 so did a log of 4,815 lines in which a server reported an outage of one of its outputs (8002, 8003) and its heartbeat (8004).
> - On 2026-12-24 Filebeat read the logs of two running servers, both lab builds, on the same Windows machine, with these settings and a file in place of Elasticsearch. Each of the 8,329 lines that are not commands arrived once, unchanged. No server started a new file in that time.
> - The two searches for [alerts](../README.md#alerts) are tested in the recipes for [syslog](../syslog/) and [HTTPS](../https/), which have the same pipeline.
> - Not tested: events 8005 and 8011 to 8018 from a real server in Elasticsearch, the Elastic Agent, Elastic Cloud and Logstash.

Collect the events in one way only: from this log, [sent by the server itself](../https/), with [syslog](../syslog/), or from the [Windows events](../). A search over two of them would count most events twice.

| File | What it is |
| --- | --- |
| [`pipeline.console`](pipeline.console) | The pipeline, ready to paste into Kibana. The recipes for [syslog](../syslog/) and [HTTPS](../https/) use the same one |
| [`filebeat.yml`](filebeat.yml) | Filebeat settings |
| [`searches.esql`](searches.esql) | Searches for Kibana Discover |
| [`detections.esql`](detections.esql) | The [Sigma rules](../../sigma/) as ES\|QL |
| [`country-and-hours.esql`](country-and-hours.esql) | Two searches for [alerts](../README.md#alerts): logins from a new country, and admin changes outside working hours |

## Set it up

### 1. Turn the log on

In BulletProof FTP Server open Settings, Logging, Settings. Check **Write a JSON Lines log file**, and save. The file is `bpftpserver.jsonl`, in the folder of the text log.

It gets the events that are checked under Settings, Logging, Events, **File Logging**. All of them are checked at first.

### 2. Add the pipeline and an API key

In Kibana open Dev Tools. Paste the whole of [`pipeline.console`](pipeline.console) and run it. The answer is `"acknowledged": true`.

Then run this request. The key stays on the FTP server. It can add events, but not read, change or delete them.

```json
POST /_security/api_key
{
  "name": "filebeat-bpftpserver",
  "role_descriptors": {
    "filebeat_bpftpserver": {
      "cluster": ["monitor"],
      "indices": [
        { "names": ["logs-bpftpserver.log-*"], "privileges": ["create_doc", "auto_configure"] }
      ]
    }
  }
}
```

The answer has an `id` and an `api_key`. Write them down as one value, `id` first, with a colon between them. Filebeat does not accept the `encoded` value.

### 3. Install Filebeat on the FTP server

Extract the [Filebeat ZIP for Windows](https://www.elastic.co/downloads/beats/filebeat) to `C:\Program Files\Filebeat`, and replace its `filebeat.yml` with [the one in this folder](filebeat.yml).

If the server keeps its settings or its log in another folder, change the line under `paths`.

### 4. Store the address and the key

In PowerShell as an administrator, run these commands one by one. Each `add` command asks for one value.

```powershell
cd "C:\Program Files\Filebeat"
.\filebeat.exe keystore create
.\filebeat.exe keystore add ES_HOST
.\filebeat.exe keystore add ES_API_KEY
.\filebeat.exe keystore add ES_CA_FINGERPRINT
```

- `ES_HOST`: the name or address of the Elasticsearch server, as its certificate has it, without `https://` and the port.
- `ES_API_KEY`: the key from step 2.
- `ES_CA_FINGERPRINT`: the SHA-256 fingerprint of the authority that signed the Elasticsearch certificate. On the Elasticsearch server this prints it:

```bash
sudo openssl x509 -in /etc/elasticsearch/certs/http_ca.crt -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':'
```

### 5. Start the service

```powershell
.\filebeat.exe test config
.\filebeat.exe test output
powershell -ExecutionPolicy Bypass -File .\install-service-filebeat.ps1
Start-Service filebeat
Get-Service filebeat
```

### 6. Search

Make a login with a wrong password. In Kibana open Discover, and select **Query in ES|QL** if you see that button (a new Kibana starts in this mode). Run the first search in [`searches.esql`](searches.esql).

If a search answers `Unknown column`, no event with that value has arrived yet. If that stays so, run this search. It shows why Elasticsearch could not store a line, for example because the pipeline from step 2 is missing:

```esql
FROM logs-bpftpserver.log-*::failures
| KEEP @timestamp, error.message
```

## Good to know

- **Commands are left out.** `filebeat.yml` does not send the commands of the clients and the answers of the server, which are most of the log. To send them too, remove its `exclude_lines` line.
- **A line that Filebeat sends again is stored once**, for example after a power failure. The pipeline gives it the same document ID, so Elasticsearch keeps one. This works within one index of the data stream, and Elasticsearch starts a new index after 30 days or 50 GB.
- **Keep the folder `C:\Program Files\Filebeat-Data`** if you install Filebeat again. It has Filebeat's place in the log. Without it Filebeat sends the whole log again, and the lines from an earlier index are stored twice.
- **A line that the pipeline cannot read is kept** in `message`, with `event.kind` set to `pipeline_error`. The last search finds these lines.
- **Hidden values.** The Enterprise edition can write a hash in place of a user name, an address or a path (Settings, Logging, Events, **Rules for Each Output**). It arrives in the same field, as `hash:` and the hash. The searches and rules still work, because the same name always has the same hash.
- **Heartbeat.** The server writes event 8004 every 5 minutes. One of the searches lists the servers that have stopped doing so.
- **Old logs.** Filebeat also sends what is in the log when it starts, and in old log files that are not compressed. Each event keeps its own time.

## Value names

| In the log | In Elasticsearch |
| --- | --- |
| `time` | `@timestamp` |
| `action` | `event.action` |
| `event_id` | `event.code`, as text. The numbers are those of the [Windows events](https://bpftpserver.com/docs/siem/elastic#field-reference). Nothing if the event has no number |
| `category` | `bpftpserver.category`. `event.category` and `event.type` have the words of the schema. `event.kind` is `event`, or `alert` for an alert that the server raised itself (8011 to 8018) |
| `level` | `log.level` |
| `result` | `bpftpserver.result`, and `event.outcome`: `success`, or `failure` for anything else |
| `session` | `bpftpserver.session` |
| `protocol` | `network.protocol`, in lower case |
| `user` | `user.name` |
| `logged_in` | `bpftpserver.logged_in` |
| `anonymous` | `bpftpserver.anonymous` |
| `group` | `user.group.name` |
| `client_ip` | `source.address`, and `source.ip` if it is an IP address |
| `client_port` | `source.port` |
| `client_host` | `source.domain` |
| `auth_method` | `bpftpserver.auth_method` |
| `command` | `bpftpserver.command` |
| `path` | `file.path`, and its parts `file.directory`, `file.name` and `file.extension` |
| `target_path` | The new name of a renamed file, in `file.path`. `bpftpserver.path` and `bpftpserver.target_path` have the old and the new name |
| `bytes` | `network.bytes`, and `source.bytes` for an upload or `destination.bytes` for a download |
| `duration_ms` | `event.duration`, in nanoseconds |
| `reason` | `event.reason` |
| `message` | `message` |
| `data` | `bpftpserver.data`, with the names it has in the log. For an admin change (8001) `user.name` has `admin_user` too. For a ban (4015) `banned_address` is there |

A value that the server does not know is left out. A value that a later build adds arrives as `bpftpserver.` and its name in the log.
