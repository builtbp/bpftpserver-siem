# Sample events

Made-up events for testing parsers and rules. Every user name, address, host name and path is made up.

## Windows events

The form is that of real events of 2027.0.0.1 BETA: the same layout, number of values, names and texts.

| File | Contents |
| --- | --- |
| [`eventlog/basic-events.xml`](eventlog/basic-events.xml) | 28 events, one or more of each common kind: connect, login, folder change, upload, download, aborted download, rename, new folder, delete, denied delete, failed logins, ban, allowed address, refused connection, FTPS and SFTP errors, admin changes, license messages, the state of the server's logs |
| [`eventlog/basic-events-without-names.xml`](eventlog/basic-events-without-names.xml) | The same events as an earlier build writes them, without names, and one event 0 |
| [`eventlog/detection-traffic.xml`](eventlog/detection-traffic.xml) | 217 events: a brute force, a password spray, a mass download, a mass delete, and normal failed logins and refused SSH keys that should not alert |

One event per line, in the XML that a Splunk forwarder sends with `renderXml = true`. The admin changes (8001) and the state of the logs (8002 to 8004) follow the server's event contract; no build you can download writes them yet.

## JSON Lines log

The form is that of a log that a lab build of the server wrote. `data`, the last value of each line, and the lines about the state of the logs (8002 to 8004) came into the server later. They follow the server's event contract. No build you can download writes this log yet.

| File | Contents |
| --- | --- |
| [`json-log/basic-lines.jsonl`](json-log/basic-lines.jsonl) | 45 lines: the basic events above, and lines without an Event ID, such as the commands of a client |
| [`json-log/detection-traffic.jsonl`](json-log/detection-traffic.jsonl) | The 217 events of the detection traffic above |
| [`json-log/odd-lines.jsonl`](json-log/odd-lines.jsonl) | 17 lines that are hard to read: long names, line breaks and control characters in a name, sizes over 4 GB, an address that is not an IP address, cut-off lines |

## Make them again

`python3 tools/make_samples.py` writes the files again. The tests fail if they are out of date.

Planned: the same events as RFC 5424 syslog, once the server writes that format.
