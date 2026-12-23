# Sent by the server itself

BulletProof FTP Server can send its events over HTTPS, with nothing to install on the FTP server. Filebeat runs on another machine, the collector, and hands the events to Elasticsearch. There they look like those of the [JSON Lines log](../json-log/), so the pipeline, the searches and the rules are the same.

> **For builds later than 2027.0.0.1 BETA**, with the Enterprise edition or during the trial. That beta cannot do this, and no later build can be downloaded yet. Until then, send the [Windows events with Winlogbeat](../).
>
> **What is tested.** For every change to this folder, the **Elastic recipe** check starts with a new Ubuntu machine at GitHub and follows steps 1 to 5 below. A script sends the events in the way the server does, and each of them twice. The check compares every value and every search with the log, and makes sure that Elasticsearch has each event once. Filebeat and Elasticsearch are 9.6.0.
>
> - The events in that check are [samples](../../samples/): made up, in the form of the server's log. On 2026-12-23 a lab build of the server sent 5,179 events of its own to Filebeat and Elasticsearch 9.6.0, with FTP, FTPS and SFTP, admin changes (8001) and limited mode (5002). Each of them arrived once, with the right values. Elasticsearch was stopped for three minutes in between, and Filebeat was killed and started again three minutes later. 6,581 events from the logs of other lab builds went through the same settings and pipeline too.
> - Not tested: events 8005 and 8011 to 8018 from a real server, a proxy or a load balancer, a certificate from an authority, the RPM package, the Elastic Agent, Elastic Cloud and Logstash.

Collect the events in one way only: this one, from the [JSON Lines log](../json-log/), with [syslog](../syslog/), or from the [Windows events](../). A search over two of them would count most events twice.

Take the [JSON Lines log](../json-log/) if you can install Filebeat on the FTP server. Every edition writes it, and Filebeat sends what it missed when Elasticsearch or the network was away. The server keeps the events that the collector has not taken yet only in memory.

## Set it up

### 1. Add the pipeline and an API key

Do [step 2 of the JSON Lines recipe](../json-log/README.md#2-add-the-pipeline-and-an-api-key). The key then stays on the collector.

### 2. Install Filebeat on the collector

Install [Filebeat for Linux](https://www.elastic.co/downloads/beats/filebeat) from the DEB or RPM package, and replace `/etc/filebeat/filebeat.yml` with [the one in this folder](filebeat.yml). The machine with Elasticsearch can be the collector.

### 3. Make a certificate and a password

The FTP server encrypts the events, and sends them only to the collector that has this certificate. It lasts 10 years.

```bash
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=https collector" \
  -keyout /etc/filebeat/https.key -out /etc/filebeat/https.crt
sudo openssl x509 -in /etc/filebeat/https.crt -noout -fingerprint -sha256 | cut -d= -f2
```

The last line is the fingerprint of the certificate. This makes a password, with which the FTP server signs in at the collector:

```bash
openssl rand -hex 24
```

You need both in step 6.

### 4. Store the address, the key and the password

Each `add` command asks for one value. The first three are the values of [step 4 of the JSON Lines recipe](../json-log/README.md#4-store-the-address-and-the-key), and the last one is the password from step 3.

```bash
sudo filebeat keystore create
sudo filebeat keystore add ES_HOST
sudo filebeat keystore add ES_API_KEY
sudo filebeat keystore add ES_CA_FINGERPRINT
sudo filebeat keystore add HTTPS_PASSWORD
```

### 5. Start the service

```bash
sudo filebeat test config
sudo filebeat test output
sudo systemctl enable --now filebeat
systemctl status filebeat --no-pager
```

Then open TCP port 8443 in the collector's firewall, **for the address of the FTP server only**.

### 6. Turn it on

In BulletProof FTP Server open **Settings > Logging > Log Shipping**. Fill in the page:

| Field | Value |
| --- | --- |
| **Send the log events to this collector** | Checked |
| **Send to** | Another collector (JSON over HTTPS) |
| **Address** | `https://collector.example.com:8443/bpftpserver?wait_for_completion_timeout=20s`, with the name of the collector |
| **SHA-256 fingerprint** | The fingerprint from step 3 |
| **Sign in with** | User name and password |
| **User name** | `bpftpserver` |
| **Password** | The password from step 3 |
| **Format** | One JSON array |

Keep the end of the address, `?wait_for_completion_timeout=20s`. With it Filebeat answers when Elasticsearch has the events. Without it Filebeat says yes at once, and the events are lost if it stops before it has sent them.

When you leave the box, the page moves what follows the port to **Path of the address**, and hides it there like a password. That is right.

Select **Send a Test Event**. The page says whether the collector has taken it. In Elasticsearch its `event.code` is 8006. Then save.

The collector gets the events that are checked under Settings, Logging, Events, **File Logging**. All of them are checked at first.

### 7. Search

Make a login with a wrong password. In Kibana open Discover, and select **Query in ES|QL** if you see that button (a new Kibana starts in this mode). Run the first search in [`searches.esql`](../json-log/searches.esql). The rules are in [`detections.esql`](../json-log/detections.esql), and two searches for [alerts](../README.md#alerts) in [`country-and-hours.esql`](../json-log/country-and-hours.esql).

If an event arrived and could not be stored, the search in [step 6 of the JSON Lines recipe](../json-log/README.md#6-search) says why.

## Good to know

- **Only events with an Event ID are sent:** logins, transfers, refused requests, errors and admin changes. The rules use only these. For the rest check **Also send the lines without an event ID** on the same page. `filebeat.yml` still leaves out the commands of the clients and the answers of the server. To keep them, remove its `drop_event` lines.
- **An event is stored once.** When an answer gets lost, the server sends the events again. Each event has an ID from the server, and Elasticsearch keeps one event with this ID. This works within one index of the data stream, and Elasticsearch starts a new index after 30 days or 50 GB.
- **When the collector or Elasticsearch does not answer,** logins and transfers go on as usual. The server keeps up to 50,000 events or 64 MB in memory, and sends them later. More than that are lost. So is what still waits when the server stops, except for what it can send within 2 seconds. Event 8002 or 8003 in its other logs says how many events are lost.
- **When the collector refuses single events,** the server keeps up to 1,000 of them and tries them again, one a minute. Event 8005 in its other logs says why.
- **Heartbeat.** The server sends event 8004 every 5 minutes. One of the searches lists the servers that have stopped doing so.
- **It ends with the trial or the license.** The last event of the server is then 5002 (limited mode).
- **Hidden values.** A rule for this output can send a hash in place of a user name, an address or a path (Settings, Logging, Events, **Rules for Each Output**). It arrives in the same field, as `hash:` and the hash.
- **An event that is not from the server** is kept in `message`, with `event.kind` set to `pipeline_error`. The last search finds these.

## Value names

They are those of the [JSON Lines log](../json-log/README.md#value-names), with two more: `bpftpserver.record_id` is the ID of the event, and `bpftpserver.computer` is the full name of the FTP server, which is in `host.name` too.
