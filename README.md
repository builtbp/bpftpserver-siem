# BulletProof FTP Server: SIEM content

Configurations, searches and detection rules for collecting and analysing [BulletProof FTP Server](https://bpftpserver.com/) logs in Splunk, Microsoft Sentinel, Elastic and other SIEM tools.

BulletProof FTP Server is a Windows FTP, FTPS and SFTP server. Its upcoming release writes events to the Windows Event Log with stable event IDs, so standard collectors (the Splunk Universal Forwarder, Winlogbeat, the Azure Monitor Agent) can pick them up without a custom parser. Named Event Log fields, a JSON Lines log file and syslog output are planned for later releases. This repository holds the files you need on the SIEM side.

> **Status: first drafts; Elastic and Splunk are partly lab-tested.** Everything here is checked against synthetic samples and this repository's tests (see the **Validate** check). The Elastic and Splunk golden path (login, upload, download and failed login over FTP, FTPS and SFTP) has been run against a live server and a live SIEM; see [`elastic/`](elastic/) and [`splunk/`](splunk/). The Splunk detection searches also returned rows from live traffic (all but limited mode, 5002). In Elastic the brute-force and password-spray queries did; the others ran, but the test traffic did not trigger them. Each folder says what it holds and what it needs.

## What's here

| Folder | Contents |
| --- | --- |
| [`splunk/`](splunk/) | Universal Forwarder input, an add-on with field extractions and CIM mapping, detection and everyday searches |
| [`sentinel/`](sentinel/) | Planned: Microsoft Sentinel parsers, a workbook and analytics rules |
| [`elastic/`](elastic/) | Detection queries in ES\|QL for Winlogbeat or Elastic Agent; later an ingest pipeline for the JSON log |
| [`sigma/`](sigma/) | Vendor-neutral [Sigma](https://sigmahq.io/) detection rules (brute force, password spray, mass download, mass delete, bans, license, TLS/SSH errors) and the pipelines that map them to Splunk and Elastic |
| [`samples/`](samples/) | Synthetic events, for testing parsers and rules |
| [`tests/`](tests/), [`tools/`](tools/) | Tests and the scripts that generate samples and queries |

## Event and field reference

The event IDs and field names are a stable contract: an event ID is never renumbered or reused. The full reference will be published in the BulletProof FTP Server documentation and linked here.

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
