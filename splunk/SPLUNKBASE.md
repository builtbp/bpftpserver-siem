# Splunkbase listing

What is in the add-on's listing on [Splunkbase](https://splunkbase.splunk.com/), Splunk's app store, and how to publish a new version there. The add-on was submitted on 2026-12-24 with version 0.8.2. It is not public before Splunk has approved it.

## The package

1. In `default/app.conf` set `check_for_updates = true`, so that Splunk tells customers about a new version.
2. Build the package: `python3 tools/package_splunk_ta.py` writes `dist/TA-bpftpserver-<version>.tgz`.
3. Check it as Splunkbase does: `pip install splunk-packaging-toolkit`, then `slim validate dist/TA-bpftpserver-<version>.tgz`. AppInspect does not find everything that this check finds.
4. Splunkbase asks for a file that ends in `.tar.gz`. It is the same format, so rename a copy of the file.

## What is in the listing

The fields are in the order of the form.

| Field | Content |
| --- | --- |
| App name | BulletProof FTP Server Add-on |
| Publish as | The account that filled in the form. The page shows its name. It can hand the listing over to another account: **Editors**, then **Make owner**. |
| Hosting | Splunkbase |
| Access | Anyone can download the app |
| Content type | Splunk Add-on |
| Compatible with Splunk Enterprise only | Yes. Splunk Cloud Platform is not tested, so Splunkbase says "Rejected" for it. |
| Package | The `.tar.gz` file |
| End-user license | Apache License Version 2.0 |
| Contains encrypted code | No |
| Summary | The text below |
| Short description | Field names, a dashboard and CIM tags for the Windows events of BulletProof FTP Server |
| Details | The start of [`README.txt`](TA-bpftpserver/README.txt), "What you need", "How to use it" and "Data and privacy" |
| Installation | "Installation" and "Configuration" of `README.txt` |
| Troubleshooting | "Troubleshooting" of `README.txt` |
| Categories | Security, Fraud & Compliance; IT Operations |
| Screenshots | The four pictures in [`screenshots/`](screenshots/), uploaded one by one. They have the size Splunkbase asks for, 1200 x 900 pixels. |
| Repository | https://github.com/builtbp/bpftpserver-siem |
| I will support my app | Yes, support@bpftpserver.com |
| Release notes | What is new for a customer, from the last section of `README.txt` |
| Splunk versions | Only those that [`README.md`](README.md) names as tested |
| CIM version | None. The fields have not been checked against a data model. |

The long texts are Markdown: the button **M↓** of their editor shows the source. The editor does not know code blocks that are made by indenting. It turns them into normal text, so put searches and settings between two lines of three backticks.

### Summary

BulletProof FTP Server is an FTP, FTPS and SFTP server for Windows. It writes logins, failed logins, uploads, downloads, deletes, refused connections, license problems and errors to the Windows Event Log. This add-on gives every value in those events a field name and maps the events to the Common Information Model, so you can search them in Splunk and use them in your alerts. A dashboard shows logins, failed logins by address, password sprays, bans, downloads, deleted files, admin changes and errors. Setup steps and searches: https://bpftpserver.com/docs/siem/splunk

## New version

Only the first listing waits for a review. For a new version:

1. Change the version in `default/app.conf` (`[id]` and `[launcher]`), `app.manifest` and `README.txt`, and raise `build` in `app.conf`. A version number cannot be used twice.
2. Add the changes to the release notes in `README.txt`.
3. If the dashboard changed, take new pictures of it, with made-up events.
4. Build and check the package as above.
5. On the page of the listing select **Manage app**, then **Create new release** under **App releases**, and upload it.
6. Choose the new version in **Default release**. Without this, customers still get the old one.
