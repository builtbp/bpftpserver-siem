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
