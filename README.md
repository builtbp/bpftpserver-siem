# BulletProof FTP Server: SIEM content

Configurations, searches and detection rules for collecting and analysing [BulletProof FTP Server](https://bpftpserver.com/) logs in Splunk, Microsoft Sentinel, Elastic and other SIEM tools.

BulletProof FTP Server is a Windows FTP, FTPS and SFTP server. From [2027.0.0.1 BETA](https://bpftpserver.com/betas) on, it writes events to the Windows Event Log with stable event IDs and named values, so standard collectors (the Splunk Universal Forwarder, Winlogbeat, the Azure Monitor Agent) can pick them up without a custom parser. Builds after that beta can also write a JSON Lines log file, send syslog, and send their events to a collector over HTTPS. This repository holds the files you need on the SIEM side.

> **Status.** Each folder says what was tested, and with which versions.
>
> - **Elastic:** the [recipe](elastic/) is tested from start to finish with the server build you can download, for every change (the **Elastic recipe** check). The ones for the [JSON Lines log](elastic/json-log/), for [syslog](elastic/syslog/) and for [HTTPS](elastic/https/) are tested with made-up events.
> - **Splunk:** the [recipe](splunk/) is tested from start to finish with the server build you can download, for every change (the **Splunk recipe** check). The ones for the [JSON Lines log](splunk/json-log/), for [syslog](splunk/syslog/) and for [HTTPS](splunk/https/) are tested with made-up events.
> - **Microsoft Sentinel:** the [template](sentinel/), with its parsers, rules and workbook, was tested with a real server: on 2026-12-22 with the Azure Monitor Agent, and on 2026-12-23 with a server that sent its log to Azure itself. Both were test builds, newer than the one you can download.
> - **Sigma rules, samples and the add-on package:** checked for every change (the **Validate** check).

## What's here

| Folder | Contents |
| --- | --- |
| [`splunk/`](splunk/) | Universal Forwarder input, an add-on with field extractions, a dashboard and CIM mapping, detection and everyday searches, and searches for alerts. [For the JSON Lines log](splunk/json-log/): another forwarder input. [For syslog](splunk/syslog/): rsyslog settings and a forwarder input. [For HTTPS](splunk/https/): the server sends the events straight to Splunk |
| [`sentinel/`](sentinel/) | Microsoft Sentinel parsers, also for ASIM, analytics rules and a workbook, and a [template](sentinel/DEPLOY.md) that installs them |
| [`elastic/`](elastic/) | Winlogbeat settings, searches, detections and alerts in ES\|QL, a Kibana dashboard. [For the JSON Lines log](elastic/json-log/), [for syslog](elastic/syslog/) and [for HTTPS](elastic/https/): Filebeat settings, an ingest pipeline, searches and detections |
| [`sigma/`](sigma/) | Vendor-neutral [Sigma](https://sigmahq.io/) detection rules (brute force, password spray, mass download, mass delete, bans, license, TLS/SSH errors, a log output that stopped) and the pipelines that map them to Splunk and Elastic |
| [`samples/`](samples/) | Synthetic events and log lines, for testing parsers and rules |
| [`tests/`](tests/), [`tools/`](tools/) | Tests, among them the [Elastic and Splunk recipes](tests/recipe/) on new machines, and the scripts that generate samples and queries |

## Event and field reference

The event IDs and field names are a stable contract: an event ID is never renumbered or reused. The [field reference](https://bpftpserver.com/docs/siem/splunk#field-reference) in the documentation lists every event and field.

## Requirements

- BulletProof FTP Server with structured logging. The Windows Event Log events are in every edition; some outputs (syslog, admin audit trail) need the Business edition, and a few features need Enterprise. Each folder lists what it needs.
- The SIEM product itself, licensed by you.

## Contributing

Issues and pull requests are welcome, especially parsers and rules for other SIEM tools. Use synthetic data only: never include real user names, IP addresses, host names or passwords in an issue, rule or sample.

## Security

See [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE).

"BulletProof" and "BulletProof FTP Server" are trademarks of BuiltBP. Splunk, Microsoft Sentinel and Elastic are trademarks of their respective owners; this project is not affiliated with or endorsed by them.
