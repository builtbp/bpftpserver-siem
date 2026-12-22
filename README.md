# BulletProof FTP Server: SIEM content

Configurations, searches and detection rules for collecting and analysing [BulletProof FTP Server](https://bpftpserver.com/) logs in Splunk, Microsoft Sentinel, Elastic and other SIEM tools.

BulletProof FTP Server is a Windows FTP, FTPS and SFTP server. From [2027.0.0.1 BETA](https://bpftpserver.com/betas) on, it writes events to the Windows Event Log with stable event IDs and named values, so standard collectors (the Splunk Universal Forwarder, Winlogbeat, the Azure Monitor Agent) can pick them up without a custom parser. Builds after that beta can also write a JSON Lines log file; syslog output is planned. This repository holds the files you need on the SIEM side.

> **Status.** Each folder says what was tested, and with which versions.
>
> - **Elastic:** the [recipe](elastic/) is tested from start to finish with the server build you can download, for every change (the **Elastic recipe** check). The one for the [JSON Lines log](elastic/json-log/) is tested with a made-up log.
> - **Splunk:** logins, uploads, downloads and failed logins over FTP, FTPS and SFTP were tested in a lab, and every detection search but limited mode (5002) found live traffic. See [`splunk/`](splunk/).
> - **Microsoft Sentinel:** the install template, the parsers, the rules and the workbook's queries were tested in Microsoft Sentinel. No event has come through the Azure Monitor Agent yet. See [`sentinel/`](sentinel/).
> - **Audit commands:** tested with the server build you can download, for every change (the **Audit export** check).
> - **Sigma rules, samples and the add-on package:** checked for every change (the **Validate** check).

## What's here

| Folder | Contents |
| --- | --- |
| [`splunk/`](splunk/) | Universal Forwarder input, an add-on with field extractions and CIM mapping, detection and everyday searches |
| [`sentinel/`](sentinel/) | Microsoft Sentinel parsers, also for ASIM, analytics rules and a workbook, and a [template](sentinel/DEPLOY.md) that installs them |
| [`elastic/`](elastic/) | Winlogbeat settings, searches and detections in ES\|QL, a Kibana dashboard. [For the JSON Lines log](elastic/json-log/): Filebeat settings, an ingest pipeline, searches and detections |
| [`sigma/`](sigma/) | Vendor-neutral [Sigma](https://sigmahq.io/) detection rules (brute force, password spray, mass download, mass delete, bans, license, TLS/SSH errors) and the pipelines that map them to Splunk and Elastic |
| [`audit/`](audit/) | Commands that count the events and export them for an auditor |
| [`samples/`](samples/) | Synthetic events and log lines, for testing parsers and rules |
| [`tests/`](tests/), [`tools/`](tools/) | Tests, among them the [Elastic recipe](tests/recipe/) on a new Windows machine, and the scripts that generate samples and queries |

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
