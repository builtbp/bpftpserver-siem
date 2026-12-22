# Sample events

Made-up events for testing parsers and rules. Every user name, address, host name and path is made up. The form is that of real events of 2027.0.0.1 BETA: the same layout, number of values, names and texts.

| File | Contents |
| --- | --- |
| [`eventlog/basic-events.xml`](eventlog/basic-events.xml) | 25 events, one or more of each common kind: connect, login, folder change, upload, download, aborted download, rename, new folder, delete, denied delete, failed logins, ban, allowed address, refused connection, FTPS and SFTP errors, admin changes, license messages |
| [`eventlog/basic-events-without-names.xml`](eventlog/basic-events-without-names.xml) | The same events as an earlier build writes them, without names, and one event 0 |
| [`eventlog/detection-traffic.xml`](eventlog/detection-traffic.xml) | 217 events: a brute force, a password spray, a mass download, a mass delete, and normal failed logins and refused SSH keys that should not alert |

One event per line, in the XML that a Splunk forwarder sends with `renderXml = true`. The admin changes (8001) follow the server's event contract; no build you can download writes them yet.

`python3 tools/make_samples.py` writes the files again. The tests fail if they are out of date.

Planned: the same events as JSON Lines and as RFC 5424 syslog, once the server writes those formats.
