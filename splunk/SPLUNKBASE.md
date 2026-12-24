# Splunkbase listing

What to enter when the add-on is submitted to [Splunkbase](https://splunkbase.splunk.com/), Splunk's app store. It is not submitted yet.

## Submit

1. In `default/app.conf` set `check_for_updates = true`, so that Splunk tells customers about a new version. Then build the package: `python3 tools/package_splunk_ta.py` writes `dist/TA-bpftpserver-<version>.tgz`. Check it as Splunkbase does: `pip install splunk-packaging-toolkit`, then `slim validate dist/TA-bpftpserver-<version>.tgz`. Splunkbase asks for a file that ends in `.tar.gz`. It is the same format, so rename a copy of the file.
2. Sign in to Splunkbase with BuiltBP's vendor account. That account becomes the owner of the listing.
3. Select **Submit an app**, and read and accept the Splunk Developer Agreement.
4. Fill in the form as below. Splunkbase saves it as a draft.
5. Publish. Splunk checks the package when it is uploaded, and reviews new listings once a week.

| Field | Enter |
| --- | --- |
| App name | BulletProof FTP Server Add-on |
| Hosting | Splunkbase. This cannot be changed later. |
| Access | Anyone can download the app |
| Content type | Add-on |
| Compatible with Splunk Enterprise only | Yes. Splunk Cloud Platform is not tested. |
| License | Apache License 2.0, https://www.apache.org/licenses/LICENSE-2.0 |
| Contains encrypted code | No |
| Summary | The text below |
| Details | The start of [`README.txt`](TA-bpftpserver/README.txt), "What you need" and "How to use it" |
| Installation | "Installation" and "Configuration" of `README.txt` |
| Troubleshooting | "Troubleshooting" of `README.txt` |
| Categories | Security, Fraud & Compliance; IT Operations |
| Screenshots | The four pictures in [`screenshots/`](screenshots/). They have the size Splunkbase asks for, 1200 x 900 pixels. |
| Repository | https://github.com/builtbp/bpftpserver-siem |
| I will support my app | Yes, support@bpftpserver.com |
| Splunk versions | Only those that [`README.md`](README.md) names as tested |
| CIM version | None. The fields have not been checked against a data model. |
| Release notes | The last section of `README.txt` |

### Summary

BulletProof FTP Server is an FTP, FTPS and SFTP server for Windows. It writes logins, failed logins, uploads, downloads, deletes, refused connections, license problems and errors to the Windows Event Log. This add-on gives every value in those events a field name and maps the events to the Common Information Model, so you can search them in Splunk and use them in your alerts. A dashboard shows logins, failed logins by address, password sprays, bans, downloads, deleted files, admin changes and errors. Setup steps and searches: https://bpftpserver.com/docs/siem/splunk

## New version

Only the first listing waits for a review. For a new version:

1. Change the version in `default/app.conf` (`[id]` and `[launcher]`), `app.manifest` and `README.txt`, and raise `build` in `app.conf`. A version number cannot be used twice.
2. Add the changes to the release notes in `README.txt`.
3. If the dashboard changed, take new pictures of it, with made-up events.
4. Build the package and upload it to the listing.
