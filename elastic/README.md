# Elastic

> **Partly lab-tested** (2026-12-16; Winlogbeat, Elasticsearch and Kibana 9.6.0).
> The brute-force and password-spray queries returned rows from a live server's
> events. The others returned none, because the test traffic caused no bans and
> stayed under their limits. The Elastic Agent has not been tested.

- [`esql/detections.esql`](esql/detections.esql): the [Sigma rules](../sigma/) as ES|QL queries, for events collected by Winlogbeat or the Elastic Agent Windows integration from the Application log (provider `BulletProof FTP Server`). The server's insertion strings arrive as `winlog.event_data.param1` to `param7`; the field table is in [`sigma/README.md`](../sigma/README.md#log-source-and-fields).

Planned: an ingest pipeline for the server's JSON Lines log, with field names aligned to the Elastic Common Schema.

## Golden path run

On 2026-12-17 a login, an upload, a download and a failed login over FTP, explicit FTPS and SFTP all reached Elasticsearch: 12 of 12 checks in [`check_elastic.py`](https://github.com/builtbp/bpftpserver/blob/master/tests/siem/check_elastic.py) passed (Winlogbeat and Elasticsearch 9.6.0, a lab build of server commit `0ed82a1d`). It passed 12 of 12 again on 2026-12-18 with a fresh build of master, commit `8f4be27e`. Both were built on a build machine; neither is the signed installer customers download. This checks that the events arrive with the right fields; it does not run the queries above. See [bpftpserver#1900](https://github.com/builtbp/bpftpserver/issues/1900).

## Lab dashboard

- [`dashboard/bpftpserver-siem-lab.ndjson`](dashboard/bpftpserver-siem-lab.ndjson): the dashboard from that run. In Kibana, create a data view for `winlogbeat-*`, then import the file under **Stack Management > Saved Objects**. Importing it into a clean Kibana has not been tried.
- The **Bytes downloaded by account** panel adds up completed (3012) and aborted (3013) downloads on purpose. On transfer events `param6` is the byte count ([server event contract](https://github.com/builtbp/bpftpserver/blob/master/docs/event-log-ids.md#fields)); it is `Protocol` only on failed logins (2003).
- [`screenshots/dashboard.png`](screenshots/dashboard.png): the dashboard with the synthetic test data.

## Admin changes (event 8001), not tested

Event 8001 is written each time an administrator changes a server setting or a user or group account in the console or the service (not with the `bpftpserver_adduser` command-line tool, whose changes are in the admin audit file only), one event per changed value, in the Business and Enterprise editions and the trial (setting **Admin changes**, on by default). A password, key or other secret is `(hidden)` in both values. Reference: [Admin Audit](https://bpftpserver.com/docs/admin/audit).

Winlogbeat names the values by position, `param1` to `param9`, in the order below. This query has not been run against a live Elastic system.

| Position | Field | Meaning |
| --- | --- | --- |
| 1 | `User` | The Windows account that made the change, `DOMAIN\name` (not an FTP account) |
| 2 | `Machine` | The computer it was made on |
| 3 | `Origin` | `local console`, or `remote desktop from` the client's name and address |
| 4 | `Program` | `console` or `service` |
| 5 | `Page` | The settings page, or `User accounts` / `Groups` |
| 6 | `Setting` | `section/key`; for an account the section is the account name |
| 7 | `Action` | `added`, `changed` or `removed` |
| 8 | `OldValue` | The value before; `(none)` when it did not exist, `(hidden)` for a secret |
| 9 | `NewValue` | The value after, shown the same way |

```esql
FROM winlogbeat-*
| WHERE winlog.provider_name == "BulletProof FTP Server" AND event.code == "8001"
| KEEP @timestamp, winlog.event_data.param1, winlog.event_data.param2, winlog.event_data.param3, winlog.event_data.param4, winlog.event_data.param5, winlog.event_data.param6, winlog.event_data.param7, winlog.event_data.param8, winlog.event_data.param9
| SORT @timestamp DESC
```
