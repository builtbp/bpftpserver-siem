# Sigma rules

> **Tested with events from a live server.** The rules pass sigma-cli's validators, and [`tests/test_detections.py`](../tests/test_detections.py) checks their thresholds and time windows against the synthetic traffic in [`samples/`](../samples/).
>
> - **Elasticsearch 9.6.0 and Splunk Enterprise 10.9.0.3:** for every change, the converted queries run against events from the server build you can download, and must return the expected rows. [`elastic/README.md`](../elastic/README.md) and [`splunk/README.md`](../splunk/README.md) say which events the tests write themselves.
> - **JSON Lines log:** its queries run in Elasticsearch and in Splunk, against a [made-up log](../samples/).
> - **Microsoft Sentinel:** the analytics rules made from these files raised their alerts there, from the events of a test build that the Azure Monitor Agent collected on 2026-12-22. The rule for a log output that stopped did so from made-up events. [What was tested](../sentinel/analytics-rules/README.md#what-was-tested) says how.

[Sigma](https://sigmahq.io/) is a vendor-neutral format for detection rules. `sigma-cli` converts these rules into your SIEM's query language.

## Rules

| File | Detects | Level |
| --- | --- | --- |
| [`bpftp_credential_attacks.yml`](rules/bpftp_credential_attacks.yml) | Brute force: 10+ failed logins for one account from one address in 5 minutes. Password spray: failed logins for 5+ accounts from one address in 10 minutes | high |
| [`bpftp_mass_download.yml`](rules/bpftp_mass_download.yml) | 100+ finished downloads by one account in 10 minutes | medium |
| [`bpftp_mass_delete.yml`](rules/bpftp_mass_delete.yml) | 50+ file deletes by one account in 10 minutes | medium |
| [`bpftp_address_banned.yml`](rules/bpftp_address_banned.yml) | The server banned an address, or blocked it for a time | medium |
| [`bpftp_license_limited_mode.yml`](rules/bpftp_license_limited_mode.yml) | The license expired and the server is in limited mode | high |
| [`bpftp_secure_protocol_error.yml`](rules/bpftp_secure_protocol_error.yml) | FTPS (TLS) or SFTP (SSH) errors | low |
| [`bpftp_log_output_stopped.yml`](rules/bpftp_log_output_stopped.yml) | The server could not write one of its logs, lost lines of it, or a collector refused some. No build that you can download writes these events yet | high |

Base rules and the correlation rules built on them share a file, so `sigma-cli` can resolve them.

Two more alerts are not here, because Sigma has no words for what they compare: a login from a country that is new for the account, and an admin change outside your working hours. They are searches for [Splunk](../splunk/README.md#alerts) and [Elastic](../elastic/README.md#alerts), and [rules for Microsoft Sentinel](../sentinel/analytics-rules/).

Two exceptions keep normal use from raising an alert:

- **Refused SSH keys** (event 2003 with the method `publickey`) are not counted as failed logins. An SSH client usually offers all its keys before the password, and the server writes an event for each key it refuses.
- **An allowed address** is not a ban. The text of event 4015 names the address: `[-address]` is a ban, `[!address]` a temporary block. 2027.0.0.1 BETA writes the same event when an administrator allows an address, `[+address]`.

**A name in several spellings is one account.** A failed login has the name as the client typed it. The queries for Splunk and Elastic make it lower case before they count, so `admin` and `Admin` are the same account, as in the server's own alerts.

## Time windows

The correlation rules count events in **fixed windows** aligned to the clock (Splunk `bin _time span=5m`, ES|QL `DATE_TRUNC`), which is what the Sigma backends generate. A burst that straddles a window boundary is split in two, so it can stay under the threshold in both halves. Any burst of at least twice the threshold minus one inside one window length always trips the rule, and sustained attacks trip it in every window.

If you need a sliding window in Splunk, replace the `bin` and `stats` lines with `streamstats`, for example for brute force:

````spl
eventtype="bpftp_events" bpftp_event_id=2003 NOT bpftp_auth_method="publickey"
| eval bpftp_user=lower(bpftp_user)
| sort 0 _time
| streamstats time_window=5m count as event_count by bpftp_client_ip bpftp_user
| where event_count >= 10
````

The mass-download and mass-delete rules need the server's file activity rows turned on (**Settings > Logging > Events > Windows Event Log**); they are off by default.

## Log source and fields

The rules use their own log source, `product: bpftpserver`, `service: eventlog`. The field names are the ones the server writes. A pipeline maps them to where each SIEM stores them:

| Rule field | Position in the event | Splunk (TA-bpftpserver) | Elastic (Winlogbeat) | Elastic (JSON Lines log) | Microsoft Sentinel (`BPFTPEvents`) |
| --- | --- | --- | --- | --- | --- |
| `EventID` | Event ID | `bpftp_event_id` | `winlog.event_id` | `event.code` | `EventID` |
| `User` | 1 | `bpftp_user` | `winlog.event_data.User` | `user.name` | `User` |
| `ClientIP` | 2 | `bpftp_client_ip` | `winlog.event_data.ClientIP` | `source.address` | `ClientIP` |
| `SessionID` | 3 | `bpftp_session` | `winlog.event_data.SessionID` | `bpftpserver.session` | `SessionID` |
| `Path` | 4 | `bpftp_path` | `winlog.event_data.Path` | `file.path` | `FilePath` |
| `Detail` | 5 | `bpftp_detail` | `winlog.event_data.Detail` | `message` | `Detail` |
| `Protocol` | 6 (failed login) | `bpftp_protocol` | `winlog.event_data.Protocol` | `network.protocol`, in lower case | `Protocol` |
| `Method` | 7 (failed login) | `bpftp_auth_method` | `winlog.event_data.Method` | `bpftpserver.auth_method` | `Method` |

With Winlogbeat the names need the settings in [`elastic/winlogbeat/winlogbeat.yml`](../elastic/winlogbeat/winlogbeat.yml). Without them Winlogbeat can number the values (`param1`, `param2`), and the rules find nothing. For the JSON Lines log the names come from the pipeline in [`elastic/json-log/`](../elastic/json-log/).

## Convert

```sh
pip install -r requirements-dev.txt
sigma convert -t splunk -p sigma/pipelines/splunk-bpftpserver.yml sigma/rules
sigma convert -t esql   -p sigma/pipelines/elastic-winlogbeat-bpftpserver.yml sigma/rules
sigma convert -t esql   -p sigma/pipelines/elastic-json-bpftpserver.yml sigma/rules
```

Ready-made output: [`splunk/searches/detections.spl`](../splunk/searches/detections.spl), [`elastic/esql/detections.esql`](../elastic/esql/detections.esql) and [`elastic/json-log/detections.esql`](../elastic/json-log/detections.esql), regenerated with `tools/convert_sigma.sh`.

For Microsoft Sentinel, [`build_analytics_rules.py`](../sentinel/tools/build_analytics_rules.py) writes [analytics rules](../sentinel/analytics-rules/) from the same files. It does not use `sigma-cli`:

```sh
python sentinel/tools/build_analytics_rules.py
```
