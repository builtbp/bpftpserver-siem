# Syslog

Send BulletProof FTP Server's syslog messages to Elasticsearch, with nothing to install on the FTP server. Filebeat runs on another machine, the collector, and receives the messages over TLS. In Elasticsearch the events look like those of the [JSON Lines log](../json-log/), so the pipeline, the searches and the rules are the same.

> **For builds later than 2027.0.0.1 BETA.** That beta does not send syslog, and no later build can be downloaded yet. Until then, send the [Windows events with Winlogbeat](../).
>
> **What is tested.** For every change to this folder, the **Elastic recipe** check starts with a new Ubuntu machine at GitHub and follows steps 1 to 5 below. A script sends the messages in the way the server does. The check compares every value and every search with the messages. Filebeat and Elasticsearch are 9.6.0.
>
> - The messages in that check are [samples](../../samples/): made up, in the form of the server's [syslog messages](#value-names). A lab build of the server sent 3,083 messages to a test script on 2026-12-22, with FTP, FTPS and SFTP, admin changes (8001) and limited mode (5002). They went through the same settings and pipeline too: each of the 1,171 messages that are not commands arrived once, with the right values.
> - On 2026-12-24 a newer lab build sent its messages over TLS to Filebeat on a machine with Ubuntu 24.04, with these settings and a file in place of Elasticsearch. Filebeat was stopped for 80 seconds while clients caused more messages than the server keeps. Each of the 2,346 messages that arrived, without the commands, had the right values, and event 8003 gave the right number of lost ones. The server's own alerts (8011 to 8017) were among the messages. Step 6 was done in the window of a build of that day, in another test.
> - The two searches for [alerts](../README.md#alerts) are tested with made-up logins and admin changes. The test runs the first one for many points in time, and the second one with different time zones, hours and days.
> - Not tested: events 8002, 8005 and 8018 from a real server, the RPM package, UDP, TCP without TLS, RFC 3164, the Elastic Agent, Elastic Cloud and Logstash.

Collect the events in one way only: with syslog, [sent by the server itself](../https/), from the [JSON Lines log](../json-log/), or from the [Windows events](../). A search over two of them would count most events twice.

Take the [JSON Lines log](../json-log/) if you can install Filebeat on the FTP server. Every edition writes it, no value is shortened, and Filebeat sends what it missed when Elasticsearch or the network was away. Syslog needs the Business or Enterprise edition or the trial, and keeps at most 1,024 messages for a collector that does not answer. With the Enterprise edition the server can also send the events over [HTTPS](../https/): it keeps up to 50,000 of them, shortens no value, and sends an event again when it gets no answer.

## Set it up

### 1. Add the pipeline and an API key

Do [step 2 of the JSON Lines recipe](../json-log/README.md#2-add-the-pipeline-and-an-api-key). The key then stays on the collector.

### 2. Install Filebeat on the collector

Install [Filebeat for Linux](https://www.elastic.co/downloads/beats/filebeat) from the DEB or RPM package, and replace `/etc/filebeat/filebeat.yml` with [the one in this folder](filebeat.yml). The machine with Elasticsearch can be the collector.

### 3. Make a certificate

The FTP server encrypts the messages, and sends them only to the collector that has this certificate. It lasts 10 years.

```bash
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=syslog collector" \
  -keyout /etc/filebeat/syslog.key -out /etc/filebeat/syslog.crt
sudo openssl x509 -in /etc/filebeat/syslog.crt -noout -fingerprint -sha256 | cut -d= -f2
```

The last line is the fingerprint of the certificate. You need it in step 6.

### 4. Store the address and the key

Each `add` command asks for one value. They are the three values of [step 4 of the JSON Lines recipe](../json-log/README.md#4-store-the-address-and-the-key).

```bash
sudo filebeat keystore create
sudo filebeat keystore add ES_HOST
sudo filebeat keystore add ES_API_KEY
sudo filebeat keystore add ES_CA_FINGERPRINT
```

### 5. Start the service

```bash
sudo filebeat test config
sudo filebeat test output
sudo systemctl enable --now filebeat
systemctl status filebeat --no-pager
```

Then open TCP port 6514 in the collector's firewall, **for the address of the FTP server only**. Filebeat takes messages from every machine that can reach this port, and anybody who can send one can make up an event.

### 6. Turn syslog on

In BulletProof FTP Server open Settings, Logging, Settings. Fill in the group **Syslog**, and save.

| Field | Value |
| --- | --- |
| **Send the selected events to a syslog collector** | Checked |
| **Host** | The name or address of the collector |
| **Port** | `6514` |
| **Transport** | TLS |
| **RFC 3164 for an older collector** | Not checked. The older format has no names |
| **Trust certificate** | The fingerprint from step 3 |

Leave **Facility** and **App name** as they are.

The collector gets the events that are checked under Settings, Logging, Events, **File Logging**. All of them are checked at first.

### 7. Search

Make a login with a wrong password. In Kibana open Discover, and select **Query in ES|QL** if you see that button (a new Kibana starts in this mode). Run the first search in [`searches.esql`](../json-log/searches.esql). The rules are in [`detections.esql`](../json-log/detections.esql), and two searches for [alerts](../README.md#alerts) in [`country-and-hours.esql`](../json-log/country-and-hours.esql).

Nothing there? If the FTP server cannot reach the collector, it writes event 8002 with the reason to its other logs. If a message arrived and could not be stored, the search in [step 6 of the JSON Lines recipe](../json-log/README.md#6-search) says why.

## Good to know

- **Commands are left out.** `filebeat.yml` does not store the commands of the clients and the answers of the server, which are most of the messages. To keep them, remove its `drop_event` lines.
- **Long values are shortened.** A message has at most 480 bytes of each value. That is enough for most paths.
- **When the collector does not answer,** the server tries again every 5 seconds and keeps up to 1,024 messages. More than that are lost, and event 8003 says how many. Both numbers include the commands, which are left out here. A message that was on its way when the connection broke can be lost, or arrive twice.
- **Heartbeat.** The server sends event 8004 every 5 minutes. One of the searches lists the servers that have stopped doing so.
- **Syslog ends with the trial or the license.** The last message of the server is then event 5002 (limited mode).
- **Hidden values.** The Enterprise edition can send a hash in place of a user name, an address or a path (Settings, Logging, Events, **Rules for Each Output**). It arrives in the same field, as `hash:` and the hash.
- **A message that is not from the server,** or that Filebeat cannot read, is kept in `message`, with `event.kind` set to `pipeline_error`. The last search finds these.

## Value names

A message of the server (RFC 5424) has its values in one element:

```text
<134>1 2026-11-29T09:00:35.000-05:00 ftp01.example.com bpftpserver 4312 UL_Done [bpftp@67896 action="UL_Done" event_id="3002" ... user="alice" ... bytes="482113" ...] INFO: upload finished of ...
```

They are the values of the JSON Lines log, and get the [same names](../json-log/README.md#value-names). A value that the server does not know is not in the message. The rest of the message is in `log.syslog`, and the name of the FTP server is in `host.name` too.
