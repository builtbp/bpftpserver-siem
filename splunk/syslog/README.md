# Syslog

Send BulletProof FTP Server's syslog messages to Splunk, with nothing to install on the FTP server. rsyslog runs on another machine, the collector. It receives the messages over TLS and writes them to files, and a Universal Forwarder sends the files to Splunk. The add-on gives the values the same field names as those of the Windows events, so the searches, the dashboard and the detections stay the same.

> **For builds later than 2027.0.0.1 BETA.** That beta does not send syslog, and no later build can be downloaded yet. Until then, send the [Windows events](../).
>
> **What is tested.** For every change to this folder, the **Splunk recipe** check starts with a new Ubuntu 24.04 machine at GitHub and follows steps 1 to 5 below. A script sends the messages in the way the server does. The check compares every value and every search with the messages. rsyslog is 8.2312.0, and Splunk Enterprise and the Universal Forwarder are 10.9.0.3.
>
> - The messages in that check are [samples](../../samples/): made up, in the form of the server's syslog messages. A lab build of the server sent 3,083 messages to a test script on 2026-12-22, with FTP, FTPS and SFTP, admin changes (8001) and limited mode (5002). They went through the same settings into Splunk 10.6.2.5 too: each of the 1,171 messages that are not commands arrived once, with the right values.
> - On 2026-12-24 a newer lab build sent its messages over TLS to rsyslog on a machine with Ubuntu 24.04, with these settings, but without the forwarder. rsyslog was stopped for 80 seconds while clients caused more messages than the server keeps. Each of the 1,889 messages that arrived, without the commands, had the right values, and event 8003 gave the right number of lost ones. The server's own alerts (8011 to 8017) were among the messages. Step 6 was done in the window of a build of that day, in another test.
> - The two searches for [alerts](../README.md#alerts) are tested with made-up logins and admin changes. The test runs the first one for many points in time, and the second one with different time zones, hours and days.
> - The rsyslog settings were also tried on Ubuntu 22.04, Debian 12 and Rocky Linux 9, on 2026-12-22. Every message was in the file, unchanged.
> - Not tested: events 8005 and 8018 from a real server, the RPM package of the forwarder, UDP, TCP without TLS, RFC 3164, Splunk Connect for Syslog, indexers that are not also search heads, a heavy forwarder, and Splunk Cloud Platform.

Collect the events in one way only: with syslog, [sent by the server itself](../https/), from the [JSON Lines log](../json-log/), or from the [Windows events](../). A search over two of them would count most events twice.

Take the JSON Lines log if you can install the forwarder on the FTP server. Every edition writes it, no value is shortened, and the forwarder sends what it missed when Splunk or the network was away. Syslog needs the Business or Enterprise edition or the trial, and keeps at most 1,024 messages for a collector that does not answer. With the Enterprise edition the server can also send the events [itself](../https/), without this other machine.

| Path | What it is | Where it goes |
| --- | --- | --- |
| [`rsyslog.conf`](rsyslog.conf) | Receives the messages, and writes them to files | Collector, as `/etc/rsyslog.d/bpftpserver.conf` |
| [`inputs.conf`](inputs.conf) | Collects the files | Universal Forwarder on the collector |
| [`../TA-bpftpserver/`](../TA-bpftpserver/) | Add-on: fields, event types, tags and the dashboard | Search heads, and the Splunk that gets the messages from the forwarder: your indexers, or a heavy forwarder |

## Set it up

### 1. Prepare Splunk

Do steps 2 and 3 of the [JSON Lines recipe](../json-log/README.md#set-it-up): the index `bpftpserver`, receiving on port 9997, and the add-on.

### 2. Install rsyslog on the collector

The collector is a machine with Linux. These are the packages of Ubuntu and Debian. On Red Hat Enterprise Linux and its relatives use `dnf`, with the same names.

```bash
sudo apt-get install -y rsyslog rsyslog-openssl openssl
```

### 3. Make a certificate

The FTP server encrypts the messages, and sends them only to the collector that has this certificate. It lasts 10 years.

```bash
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=syslog collector" \
  -keyout /etc/rsyslog.d/bpftpserver.key -out /etc/rsyslog.d/bpftpserver.crt
sudo openssl x509 -in /etc/rsyslog.d/bpftpserver.crt -noout -fingerprint -sha256 | cut -d= -f2
```

The last line is the fingerprint of the certificate. You need it in step 6.

### 4. Set up rsyslog

Put [`rsyslog.conf`](rsyslog.conf) on the collector as `/etc/rsyslog.d/bpftpserver.conf`. Then check it, and start rsyslog again:

```bash
sudo rsyslogd -N1
sudo systemctl restart rsyslog
systemctl status rsyslog --no-pager
```

It warns that a CA certificate is not set. That is right: the FTP server does not show a certificate, so there is none to check.

rsyslog writes one file for each day to `/var/log/bpftpserver`, and does not delete any. This deletes those older than a week, every day:

```bash
sudo tee /etc/cron.daily/bpftpserver << 'END'
#!/bin/sh
find /var/log/bpftpserver -name '*.log' -mtime +7 -delete
END
sudo chmod +x /etc/cron.daily/bpftpserver
```

Then open TCP port 6514 in the collector's firewall, **for the address of the FTP server only**. rsyslog takes messages from every machine that can reach this port, and anybody who can send one can make up an event.

### 5. Install the Universal Forwarder on the collector

Download the DEB package of the [Universal Forwarder](https://www.splunk.com/en_us/download/universal-forwarder.html). Install it, and make a folder for its settings:

```bash
sudo dpkg -i splunkforwarder-*.deb
sudo mkdir -p /opt/splunkforwarder/etc/apps/bpftpserver_inputs/local
```

Put [`inputs.conf`](inputs.conf) in that folder, and next to it the `outputs.conf` of the [Windows events](../README.md#set-it-up), with the name of your Splunk host. Then start the forwarder. The first command also accepts Splunk's license, and makes the service:

```bash
sudo /opt/splunkforwarder/bin/splunk enable boot-start -systemd-managed 1 -user splunkfwd --accept-license --answer-yes --no-prompt
sudo systemctl start SplunkForwarder
systemctl status SplunkForwarder --no-pager
```

Other users of the collector cannot read the messages, and nor can the user `splunkfwd`. The service can: the first command gives it the right to read every file (`AmbientCapabilities=CAP_DAC_READ_SEARCH`). A forwarder that you start without that service does not have this right.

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

Search `index=bpftpserver sourcetype=bpftpserver:syslog | stats count by bpftp_log_action`. It lists the kinds of events that have arrived.

Then use the [searches](../README.md#everyday-searches), the [dashboard](../README.md#dashboard), the [detections](../searches/detections.spl) and the [alerts](../README.md#alerts) of the Windows events.

Nothing there? If the FTP server cannot reach the collector, it writes event 8002 with the reason to its other logs. If `/var/log/bpftpserver` on the collector has a file with the messages, look at the forwarder's own log, `/opt/splunkforwarder/var/log/splunk/splunkd.log`.

## Good to know

- **Commands are left out.** rsyslog does not write the commands of the clients and the answers of the server, which are most of the messages. To keep them, remove the line with `FTPClient_Protocol_` from its settings.
- **Repeated messages.** On Ubuntu rsyslog keeps only the first of several messages with the same text. For the failed logins of an attack that is wrong, so the settings turn it off, for all logs of the collector.
- **Long values are shortened.** A message has at most 480 bytes of each value. That is enough for most paths.
- **Spaces.** Splunk removes spaces at the start and the end of a value. A login as `admin ` shows up as `admin`.
- **When the collector does not answer,** the server tries again every 5 seconds and keeps up to 1,024 messages. More than that are lost, and event 8003 says how many. Both numbers include the commands, which are left out here. A message that was on its way when the connection broke can be lost, or arrive twice.
- **Heartbeat.** The server sends event 8004 every 5 minutes. One of the searches lists the servers that have stopped doing so.
- **Syslog ends with the trial or the license.** The last message of the server is then event 5002 (limited mode).
- **Events without an Event ID**, such as the start of the server, are not in `eventtype=bpftp_events`. This search has them: `index=bpftpserver sourcetype=bpftpserver:syslog bpftp_log_action=* NOT bpftp_event_id=*`.
- **A message that is not from the server** has no fields. This search has them: `index=bpftpserver sourcetype=bpftpserver:syslog NOT bpftp_log_action=*`.
- **Hidden values.** The Enterprise edition can send a hash in place of a user name, an address or a path (Settings, Logging, Events, **Rules for Each Output**). It arrives in the same field, as `hash:` and the hash.

## Field names

A message of the server (RFC 5424) has its values in one element:

```text
<134>1 2026-11-29T09:00:35.000-05:00 ftp01.example.com bpftpserver 4312 UL_Done [bpftp@67896 action="UL_Done" event_id="3002" ... path="C:\\ftp\\alice\\report.pdf" bytes="482113" ...] INFO: upload finished of ...
```

They are the values of the JSON Lines log, and get the [same fields](../json-log/README.md#field-names). `host` is the name of the FTP server, not that of the collector. A value that the server does not know is not in the message, and has no field.

The add-on also shows each value under the name that it has in the message, such as `path`. There a `\`, `"` or `]` still has the `\` in front of it that the format asks for. In a field that starts with `bpftp_` it does not.
