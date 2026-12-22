# Elastic

Send BulletProof FTP Server's Windows events to Elasticsearch with Winlogbeat, and search them in Kibana.

> **Tested from start to finish.** For every change to this folder, the **Elastic recipe** check starts with a new Windows Server 2022 machine at GitHub. It installs the build customers can download (2027.0.0.1 BETA), follows steps 2 to 5 below, makes FTP traffic, and runs every search. It compares each value and each search result with the Windows log. Winlogbeat and Elasticsearch are 9.6.0.
>
> - The free trial of that build has FTPS and SFTP turned off. Logins, uploads, downloads and failed logins over FTPS and SFTP were tested on 2026-12-17 and 2026-12-18 with lab builds of the server.
> - The test writes some events to the Windows log itself, in the server's format: a banned and an allowed address (4015), refused SSH keys (2003), FTPS and SFTP errors (6001, 6002), an admin change (8001) and the state of the server's logs (8002 to 8004). It reaches limited mode (5002) by setting the machine's clock past the end of the trial.
> - Not tested: the Elastic Agent, Elastic Cloud and Logstash.

| File | What it is |
| --- | --- |
| [`winlogbeat/winlogbeat.yml`](winlogbeat/winlogbeat.yml) | Winlogbeat settings: collect only this server's events, and give every value its name |
| [`esql/searches.esql`](esql/searches.esql) | Searches for Kibana Discover |
| [`esql/detections.esql`](esql/detections.esql) | The [Sigma rules](../sigma/) as ES\|QL |
| [`dashboard/bpftpserver.ndjson`](dashboard/bpftpserver.ndjson) | A Kibana dashboard: failed logins, password spray, downloads and deleted files |

Builds later than 2027.0.0.1 BETA can also write a JSON Lines log and send syslog. To collect one of those instead, with value names from the Elastic Common Schema, see [`json-log/`](json-log/) and [`syslog/`](syslog/). Syslog needs nothing installed on the FTP server.

## Set it up

[The Elastic page](https://bpftpserver.com/docs/siem/elastic) on our site has the same steps, and a list of all events and values.

### 1. Choose the events to write

In BulletProof FTP Server open Settings, Logging, Events, and keep "Write to the Windows Event Log" checked. Connections and file activity are off by default. Turn on the rows you want searches for.

### 2. Create two API keys

In Kibana open Dev Tools and run these two requests. The first key is only for the setup in step 5, and expires after a day.

```json
POST /_security/api_key
{
  "name": "winlogbeat-setup",
  "expiration": "1d",
  "role_descriptors": {
    "winlogbeat_setup": {
      "cluster": ["monitor", "manage_index_templates", "manage_ilm", "manage_ingest_pipelines"],
      "indices": [
        { "names": ["winlogbeat-*"], "privileges": ["manage"] }
      ]
    }
  }
}
```

The second key stays on the FTP server. It can add events, but not read, change or delete them.

```json
POST /_security/api_key
{
  "name": "winlogbeat-bpftpserver",
  "role_descriptors": {
    "winlogbeat_bpftpserver": {
      "cluster": ["monitor", "read_ilm", "read_pipeline"],
      "indices": [
        { "names": ["winlogbeat-*"], "privileges": ["view_index_metadata", "create_doc", "auto_configure"] }
      ]
    }
  }
}
```

Each answer has an `id` and an `api_key`. Write them down as one value, `id` first, with a colon between them. Winlogbeat does not accept the `encoded` value.

### 3. Install Winlogbeat on the FTP server

Extract the [Winlogbeat ZIP for Windows](https://www.elastic.co/downloads/beats/winlogbeat) to `C:\Program Files\Winlogbeat`, and replace its `winlogbeat.yml` with [the one in this folder](winlogbeat/winlogbeat.yml).

### 4. Store the address and the setup key

In PowerShell as an administrator, run these commands one by one. Each `add` command asks for one value.

```powershell
cd "C:\Program Files\Winlogbeat"
.\winlogbeat.exe keystore create
.\winlogbeat.exe keystore add ES_HOST
.\winlogbeat.exe keystore add ES_API_KEY
.\winlogbeat.exe keystore add ES_CA_FINGERPRINT
```

- `ES_HOST`: the name or address of the Elasticsearch server, as its certificate has it, without `https://` and the port.
- `ES_API_KEY`: the first key from step 2, `winlogbeat-setup`.
- `ES_CA_FINGERPRINT`: the SHA-256 fingerprint of the authority that signed the Elasticsearch certificate. On the Elasticsearch server this prints it:

```bash
sudo openssl x509 -in /etc/elasticsearch/certs/http_ca.crt -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':'
```

### 5. Set up the index and start the service

Test the connection and set up the index:

```powershell
.\winlogbeat.exe test config
.\winlogbeat.exe test output
.\winlogbeat.exe setup --index-management --pipelines
```

Replace the setup key with the second key, `winlogbeat-bpftpserver`. This command asks for it:

```powershell
.\winlogbeat.exe keystore add ES_API_KEY --force
```

Start the service:

```powershell
.\winlogbeat.exe test output
powershell -ExecutionPolicy Bypass -File .\install-service-winlogbeat.ps1
Start-Service winlogbeat
Get-Service winlogbeat
```

After an update of Winlogbeat, store a new setup key and repeat step 5. Each version has its own index template and pipelines, and the second key cannot add them.

### 6. Search

Make a login with a wrong password. In Kibana open Discover, and select **Query in ES|QL** if you see that button (a new Kibana starts in this mode). Run the first search in [`esql/searches.esql`](esql/searches.esql).

If a search answers `Unknown column`, no event with that value has arrived yet.

Events 8001 to 8004 come with builds later than 2027.0.0.1 BETA, in the Business and Enterprise editions and in the trial. The server writes the heartbeat (8004) every 5 minutes. You can change that on **Settings > Logging > Log Health**.

## Value names

Winlogbeat takes the names of an event's values from the first event of each kind that it reads. If that event has no names, for example because an earlier build wrote it, Winlogbeat numbers the values of every event of that kind: `param1`, `param2` and so on. It counts from `param0` if Windows has no description of the event. The script in [`winlogbeat.yml`](winlogbeat/winlogbeat.yml) turns those numbers into names. An event that the script does not know, from a later build, keeps its numbers. The searches and the dashboard use only names: `winlog.event_data.User`, `winlog.event_data.ClientIP`. The names per event are in [`sigma/README.md`](../sigma/README.md#log-source-and-fields).

## Dashboard

In Kibana open **Stack Management > Saved Objects**, select **Import**, and choose [`dashboard/bpftpserver.ndjson`](dashboard/bpftpserver.ndjson). It opens with the last 24 hours. **Bytes downloaded by account** adds up finished (3012) and aborted (3013) downloads. The [screenshot](screenshots/dashboard.png) shows made-up events.
