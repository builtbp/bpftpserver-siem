# Sent by the server itself

BulletProof FTP Server can send its events straight to Splunk over HTTPS, to Splunk's HTTP Event Collector (HEC). There is nothing to install on the FTP server, and no other machine in between. The add-on gives the values the same field names as those of the Windows events, so the searches, the dashboard and the detections stay the same.

> **For builds later than 2027.0.0.1 BETA**, with the Enterprise edition or during the trial. That beta cannot do this, and no later build can be downloaded yet. Until then, send the [Windows events](../).
>
> **What is tested.** For every change to this folder, the **Splunk recipe** check starts with a new Ubuntu 24.04 machine at GitHub and follows steps 1 to 4 below. A script sends the events in the way the server does, and each of them twice. The check compares every value with the log, and makes sure that every search counts an event once. Splunk Enterprise is 10.9.0.3.
>
> - The events in that check are [samples](../../samples/): made up, in the form of the server's log. On 2026-12-23 a lab build of the server sent 3,622 events of its own to Splunk 10.6.2.5, with FTP, FTPS and SFTP, admin changes (8001) and limited mode (5002). Each of them arrived once, with the right values. Splunk was stopped for three minutes in between.
> - Not tested: events 8011 to 8018 from a real server, a proxy or a load balancer, a certificate from an authority, a connection that breaks off, indexers that are not also search heads, a heavy forwarder, and Splunk Cloud Platform.

Collect the events in one way only: this one, the [JSON Lines log](../json-log/), [syslog](../syslog/) or the [Windows events](../). A search over two of them would count most events twice. If a forwarder already sends the events of this server, stop it first.

Take a forwarder if no event may be missing. It goes on where it stopped, also after a restart of the machine. The server keeps the events that Splunk has not taken yet only in memory.

## Set it up

### 1. Create the index

In Splunk create an index named `bpftpserver`.

### 2. Install the add-on

Install the add-on before the first event arrives, because Splunk uses a part of it while it takes the events. It goes on your search heads, and on the Splunk that takes the events: your indexers, or a heavy forwarder. Step 3 of the [Windows events](../README.md#set-it-up) shows how.

### 3. Make a token

In Splunk open **Settings > Data inputs > HTTP Event Collector**.

1. Select **Global Settings**. Set **All Tokens** to **Enabled**, keep **Enable SSL** checked, and save. The port is 8088.
2. Select **New Token**. Enter a name such as `bpftpserver`, leave **Enable indexer acknowledgement** unchecked, and select **Next**.
3. Under **Select Allowed Indexes** select `bpftpserver`. It moves to **Selected item(s)**, and becomes the **Default Index**. Without this list Splunk says "Success" for an index that it does not have, and drops the events.
4. Select **Review**, then **Submit**, and copy the **Token Value**.

### 4. Read the fingerprint of the certificate

A new Splunk has a certificate of its own making, which Windows does not trust. The FTP server accepts it by its fingerprint. On the Splunk server this prints it:

```bash
sudo -u splunk /opt/splunk/bin/splunk cmd openssl x509 -noout -fingerprint -sha256 -in /opt/splunk/etc/auth/server.pem | cut -d= -f2
```

When Splunk gets another certificate, enter its new fingerprint. For a certificate from an authority that Windows trusts, leave the fingerprint empty.

### 5. Turn it on

In BulletProof FTP Server open **Settings > Logging > Log Shipping**. Fill in the page:

| Field | Value |
| --- | --- |
| **Send the log events to this collector** | Checked |
| **Send to** | Splunk (HTTP Event Collector) |
| **Address** | `https://splunk.example.com:8088`, with the name of your Splunk server |
| **SHA-256 fingerprint** | The fingerprint from step 4 |
| **Token** | The token from step 3 |
| **Index** | `bpftpserver` |
| **Source type** | `bpftpserver:json` |

Select **Send a Test Event**. The page says whether Splunk has taken it, and what to search for. Then save.

Splunk gets the events that are checked under Settings, Logging, Events, **File Logging**. All of them are checked at first.

### 6. Search

Search `index=bpftpserver eventtype=bpftp_events | stats count by bpftp_event_id`. It lists the Event IDs that have arrived. 8006 is the test event.

Then use the [searches](../README.md#everyday-searches), the [dashboard](../README.md#dashboard), the [detections](../searches/detections.spl) and the [alerts](../README.md#alerts) of the Windows events.

## Good to know

- **Only events with an Event ID are sent:** logins, transfers, refused requests, errors, admin changes and the server's own alerts. The searches, the dashboard and the detections use only these. For the rest check **Also send the lines without an event ID** on the same page. Splunk then still leaves out the commands of the clients and the answers of the server, as for the [JSON Lines log](../json-log/README.md#good-to-know).
- **When Splunk does not answer,** logins and transfers go on as usual. The server keeps up to 50,000 events or 64 MB in memory, and sends them when Splunk is back. More than that are lost. So is what still waits when the server stops, except for what it can send within 2 seconds. Event 8002 or 8003 in its other logs says how many events are lost.
- **An event can be there twice.** When Splunk takes some events and its answer gets lost, the server sends them again. Both copies have the same `bpftp_record_id`, and our searches, the dashboard and the alerts count them once. For your own searches add this line after the first one:

  ```spl
  | dedup bpftp_record_id keepempty=true
  ```

  `keepempty=true` keeps the events that came another way and have no such ID. The data models of Splunk count both copies.
- **When Splunk does not accept the token or the index,** the server keeps the events and tries again every minute. The page and event 8002 in the other logs say why.
- **When Splunk refuses single events,** the server keeps up to 1,000 of them and tries them again, one a minute. Event 8005 in its other logs says why.
- **Heartbeat.** The server sends event 8004 every 5 minutes. One of the [searches](../README.md#everyday-searches) lists the servers that have stopped doing so.
- **It ends with the trial or the license.** The last event of the server is then 5002 (limited mode).
- **Hidden values.** A rule for this output can send a hash in place of a user name, an address or a path (Settings, Logging, Events, **Rules for Each Output**). It arrives in the same field, as `hash:` and the hash.

## Field names

They are those of the [JSON Lines log](../json-log/README.md#field-names), with one more:

| In the event | In Splunk |
| --- | --- |
| `record_id` | `bpftp_record_id`. The same for each copy of an event |

`host` is the name of the computer with the FTP server.
