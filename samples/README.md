# Sample events

Synthetic events for testing parsers and rules. Every user name, address, host name and path is made up.

| File | Contents |
| --- | --- |
| [`eventlog/basic-events.xml`](eventlog/basic-events.xml) | 20 events: one of each common kind (connect, login, upload, download, rename, delete, denied, failed login, ban, FTPS and SFTP errors, service and license messages, and one legacy event 0) |
| [`eventlog/detection-traffic.xml`](eventlog/detection-traffic.xml) | 203 events: a brute force, a password spray, a mass download, a mass delete, and normal failed logins that should not alert |

One event per line, in the Windows Event Log XML layout a Splunk forwarder sends with `renderXml = true`. The event IDs and positional insertion strings follow the server's event contract (summarised in [`tools/make_samples.py`](../tools/make_samples.py)).

Regenerate with `python3 tools/make_samples.py`; the tests and the GitHub check fail if the files are out of date.

Planned: the same events as JSON Lines and as RFC 5424 syslog, once the server writes those formats.
