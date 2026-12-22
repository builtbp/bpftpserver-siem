# Audit logging: count and export the events

The commands of the page [Audit logging for PCI DSS, HIPAA and SOC 2](https://bpftpserver.com/docs/compliance/audit-logging). The page says which event helps with which requirement, which rows to turn on under Settings, Logging, Events, and what the server does not record.

| File | What it does |
| --- | --- |
| [`count-events.ps1`](count-events.ps1) | Counts the last day's events by Event ID, to check that the server writes them |
| [`export-events.ps1`](export-events.ps1) | Saves 90 days of logins, failed logins, file activity and refusals as a CSV file, with times in UTC |

Run them in PowerShell on the server. They only read the Windows Event Log.

> **Tested** for every change, on a new Windows Server 2022 machine, with BulletProof FTP Server 2027.0.0.1 BETA and real FTP traffic, in Windows PowerShell 5.1 and PowerShell 7 (the **Audit export** check). The traffic includes stopped transfers, refused file actions and refused connections. The check compares every row of the CSV file with the event in the Windows log. The free trial of that build has no FTPS, no SFTP and no blocking of an address that connects too often, so the traffic is FTP, and events 4010 and 4015 are not tested.

The CSV file holds only what is still in the Application log. User names and paths come from clients: import the file into a spreadsheet as text, and do not open it directly.
