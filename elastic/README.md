# Elastic

Send BulletProof FTP Server's Windows events to Elasticsearch with Winlogbeat, and search them in Kibana.

> **Tested from start to finish.** For every change to this folder, the **Elastic recipe** check starts with a new Windows Server 2022 machine at GitHub. It installs the build customers can download (2027.0.0.1 BETA), follows steps 2 to 5 below, makes FTP traffic, and runs every search, those of the dashboard too. It compares each value and each search result with the Windows log. Winlogbeat and Elasticsearch are 9.6.0.
>
> - The free trial of that build has FTPS and SFTP turned off. Logins, uploads, downloads and failed logins over FTPS and SFTP were tested on 2026-12-17 and 2026-12-18 with lab builds of the server.
> - The test writes some events to the Windows log itself, in the server's format: a banned and an allowed address (4015), refused SSH keys (2003), FTPS and SFTP errors (6001, 6002), an admin change (8001), the state of the server's logs (8002 to 8005) and the server's own alerts (8011 to 8018). It reaches limited mode (5002) by setting the machine's clock past the end of the trial.
> - The two searches for [alerts](#alerts) are tested with made-up logins and admin changes. The test runs the first one for many points in time, and the second one with different time zones, hours and days. On 2026-12-22 both also ran as rules in Kibana 9.6.0, every minute while events came in. Kibana sent one message for each of 71 logins from a new country, and one for each of 12 hours with admin changes.
> - Not tested: the Elastic Agent, Elastic Cloud and Logstash.

| File | What it is |
| --- | --- |
| [`winlogbeat/winlogbeat.yml`](winlogbeat/winlogbeat.yml) | Winlogbeat settings: collect only this server's events, and give every value its name |
| [`esql/searches.esql`](esql/searches.esql) | Searches for Kibana Discover |
| [`esql/detections.esql`](esql/detections.esql) | The [Sigma rules](../sigma/) as ES\|QL |
| [`esql/country-and-hours.esql`](esql/country-and-hours.esql) | Two searches for [alerts](#alerts): logins from a new country, and admin changes outside working hours |
| [`dashboard/bpftpserver.ndjson`](dashboard/bpftpserver.ndjson) | A Kibana dashboard: failed logins, password spray, downloads and deleted files |

Builds later than 2027.0.0.1 BETA can do more. Collect the events in one of these ways instead, with value names from the Elastic Common Schema:

- [`json-log/`](json-log/): Filebeat reads the server's JSON Lines log. Every edition writes this log.
- [`https/`](https/): the server sends the events itself, over HTTPS, to Filebeat on another machine. Nothing to install on the FTP server. It needs the Enterprise edition or the trial.
- [`syslog/`](syslog/): the server sends syslog to Filebeat on another machine. Nothing to install on the FTP server. It needs the Business or Enterprise edition or the trial.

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

Events 8001 to 8005 come with builds later than 2027.0.0.1 BETA, in the Business and Enterprise editions and in the trial. The server writes the heartbeat (8004) every 5 minutes. You can change that on **Settings > Logging > Log Health**. Event 8005 comes in the Enterprise edition and in the trial, when the server sends its events to a collector [itself](https/) and the collector refuses some. The server writes it to its other logs only.

Events 8011 to 8018 are alerts that the server raises itself, such as a brute force or a mass download. They come with such a build in the Enterprise edition and in the trial. The limits are on **Settings > Security Options > Alerts**. The alert for admin changes outside working hours (8016) is off until you enter your working days there. A button on the same page sends a test alert (8018).

## Value names

Winlogbeat takes the names of an event's values from the first event of each kind that it reads. If that event has no names, for example because an earlier build wrote it, Winlogbeat numbers the values of every event of that kind: `param1`, `param2` and so on. It counts from `param0` if Windows has no description of the event. The script in [`winlogbeat.yml`](winlogbeat/winlogbeat.yml) turns those numbers into names. An event that the script does not know, from a later build, keeps its numbers. The searches and the dashboard use only names: `winlog.event_data.User`, `winlog.event_data.ClientIP`. The names per event are in [`sigma/README.md`](../sigma/README.md#log-source-and-fields).

## Dashboard

In Kibana open **Stack Management > Saved Objects**, select **Import**, and choose [`dashboard/bpftpserver.ndjson`](dashboard/bpftpserver.ndjson). It opens with the last 24 hours. **Bytes downloaded by account** adds up finished (3012) and aborted (3013) downloads. The [screenshot](screenshots/dashboard.png) shows made-up events.

## Alerts

[`esql/country-and-hours.esql`](esql/country-and-hours.esql) has two searches for alerts: logins from a new country, and admin changes outside your working hours. They are not Sigma rules, because Sigma has no words for them. For the JSON Lines log, syslog and what the server sends itself use [`json-log/country-and-hours.esql`](json-log/country-and-hours.esql). Make a rule of each search in Kibana:

1. Open **Stack Management > Rules**, select **Create rule**, and choose **Elasticsearch query**.
2. Select **ES|QL**, and paste one of the searches.
3. Fill in these fields:

   | Field | Logins from a new country | Admin changes |
   | --- | --- | --- |
   | **Select a time field** | `@timestamp` | `@timestamp` |
   | **Select alert group** | Create an alert for each row | Create an alert for each row |
   | **Set the time window** | 15 days | 1 day |
   | **Rule schedule** | Every 1 hour | Every 5 minutes |

4. Under **Actions** choose how Kibana tells you. Leave **Action frequency** as it is: **For each alert**, and **On status changes**.
5. Enter a name, and select **Create rule**.

Both searches find everything of the last day, and Kibana remembers what it has reported. So you get every alert once. An event that arrives more than a day late gives none.

- **Kibana needs an encryption key** to save a rule. It is [`xpack.encryptedSavedObjects.encryptionKey`](https://www.elastic.co/docs/explore-analyze/alerting/alerts/alerting-setup) in `kibana.yml`.
- **With Elastic's free license** Kibana can write an alert to its own log or to an index, but not send it by email or to a chat. You can also see the alerts under **Stack Management > Alerts**.
- **Kibana raises alerts for the newest 1,000 rows** of a run, and leaves out the others.

### Logins from a new country

The search compares a login with the logins of the same account on the same server in the 14 days before. What to know:

- **It needs the logins.** The server does not write them to the Windows Event Log by default. Turn on **User Logged In** under **Settings > Logging > Events > Windows Event Log**. They are in the JSON Lines log, in syslog and in what the server sends itself.
- **It needs Elasticsearch 9.5 or later**, because of its command `IP_LOCATION`. Elastic calls this command a preview, so a later version can change it. Elasticsearch downloads its list of addresses and countries from the internet when it first needs it. Without the list, the search finds nothing.
- **It is a hint, not a proof.** A person who travels or uses a VPN gives the same alert. Kibana's message names the server, the account and the new country. To see the other countries of the account and the addresses, run the search in Discover.
- **Each new country gives one alert for an account.** It can come again when the account has not logged in from there for 14 days.
- **It stays quiet when it has nothing to compare.** That is the case for the first login of an account, and for an address without a country. Private addresses have none, and neither have hidden ones. If the server sees only the address of a proxy in your network, this search cannot find anything.
- **Shared accounts are left out.** Many people use `anonymous` and `ftp`, from anywhere. Add the names of your own shared accounts to them.

### Admin changes outside working hours

- **Your time zone** is in the first line of the search, and **your hours** are in the line with `start`. In `days`, 0 is Sunday, 1 is Monday and 6 is Saturday. Elasticsearch knows when the clocks change.
- **Night shifts** work too. Hours that end before they start go on after midnight, and belong to the day on which they started. The same time twice is a working day of 24 hours, which starts at that time.
- **Holidays** are normal days.
- **It needs event 8001**, the row **Admin changes** under **Settings > Logging > Events > Windows Event Log**. This row is on by default. The server writes the event in builds later than 2027.0.0.1 BETA, in the Business and Enterprise editions and in the trial. Until the first one has arrived, Kibana says `Unknown column`. So change a setting of the server first, and then create the rule.
- **Each alert is one Windows account on one server in one hour.** Kibana sends it with the first change. To see how many there are and what they were about, run the search in Discover.
- **Changes through the server's admin API** have the Windows account of the server, and `programs` starts with `admin API`. If your own scripts do that at night, add a line after the one with `"8001"`: `| WHERE NOT STARTS_WITH(winlog.event_data.Program, "admin API")`. In that log, in syslog and in what the server sends itself the name is `bpftpserver.data.program`.
