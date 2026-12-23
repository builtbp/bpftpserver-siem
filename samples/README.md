# Sample events

Made-up events for testing parsers and rules. Every user name, address, host name and path is made up.

## Windows events

The form is that of real events of 2027.0.0.1 BETA: the same layout, number of values, names and texts.

| File | Contents |
| --- | --- |
| [`eventlog/basic-events.xml`](eventlog/basic-events.xml) | 32 events, one or more of each common kind: connect, login, folder change, upload, download, aborted download, rename, new folder, delete, denied delete, failed logins, ban, allowed address, refused connection, FTPS and SFTP errors, admin changes, license and certificate messages, the state of the server's logs |
| [`eventlog/basic-events-without-names.xml`](eventlog/basic-events-without-names.xml) | The same events as an earlier build writes them, without names, and one event 0 |
| [`eventlog/detection-traffic.xml`](eventlog/detection-traffic.xml) | 221 events: a brute force, a password spray, a mass download, a mass delete, and normal failed logins and refused SSH keys that should not alert. In the first two, some names are typed in upper and lower case |
| [`eventlog/security-alerts.xml`](eventlog/security-alerts.xml) | 11 events: the alerts that the server raises itself for that traffic, one or more of each other alert, and a ban |

One event per line, in the XML that a Splunk forwarder sends with `renderXml = true`. The admin changes (8001), the state of the logs (8002 to 8005) and the security alerts (8011 to 8018) follow the server's event contract; no build you can download writes them yet.

## JSON Lines log

The form is that of a log that a lab build of the server wrote, and the values in `data` follow the server's contract. No build you can download writes this log yet.

| File | Contents |
| --- | --- |
| [`json-log/basic-lines.jsonl`](json-log/basic-lines.jsonl) | 49 lines: the basic events above, and lines without an Event ID, such as the commands of a client |
| [`json-log/detection-traffic.jsonl`](json-log/detection-traffic.jsonl) | The 221 events of the detection traffic above |
| [`json-log/odd-lines.jsonl`](json-log/odd-lines.jsonl) | 26 lines that are hard to read: long names, spaces, line breaks and control characters in a name, sizes over 4 GB, an address that is not an IP address, values that a rule of the server hides, cut-off lines |
| [`json-log/security-alerts.jsonl`](json-log/security-alerts.jsonl) | The 11 security alerts above |

## Syslog messages

The same events as messages in the RFC 5424 format, one on a line. The form follows the server's syslog contract. No build you can download sends them yet.

| File | Contents |
| --- | --- |
| [`syslog/basic-messages.log`](syslog/basic-messages.log) | The 49 basic lines of the JSON Lines log above |
| [`syslog/detection-traffic.log`](syslog/detection-traffic.log) | The 221 events of the detection traffic above |
| [`syslog/odd-messages.log`](syslog/odd-messages.log) | 28 messages that are hard to read: a user name that looks like the end of a message, values with quotes and brackets, shortened values, the longest messages that the server sends over UDP and TCP, hidden values, and three that the server does not send |
| [`syslog/security-alerts.log`](syslog/security-alerts.log) | The 11 security alerts above |

Over TCP and TLS the server writes the length of a message, in bytes, and a space in front of it. The files do not have that.

## Make them again

`python3 tools/make_samples.py` writes the files again. The tests fail if they are out of date.
