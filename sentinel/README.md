# Microsoft Sentinel

Send BulletProof FTP Server's Windows events to Microsoft Sentinel with the Azure Monitor Agent. One template installs the parsers, seven detection rules and a workbook.

> **Tested in part, on 2026-12-21.** The template installed everything into a Microsoft Sentinel workspace. The parsers, the rules and the workbook's queries ran there, on made-up events and on 1,549 events that the server wrote for FTP, FTPS and SFTP clients.
>
> - Not tested yet: events that the Azure Monitor Agent collected, and the workbook in the portal.
> - Each page below says what was tested, and how.

| Page | What you get |
| --- | --- |
| [Template](DEPLOY.md) | Installs everything below into your workspace, and a data collection rule for this server's events only |
| [Parsers](parsers/README.md) | A function that gives every value of an event its own column, and parsers for ASIM, Microsoft Sentinel's common set of field names |
| [Analytics rules](analytics-rules/README.md) | The [Sigma rules](../sigma/) for Microsoft Sentinel: brute force, password spray, mass download, mass delete, banned addresses, limited mode, and FTPS and SFTP errors |
| [Workbook](workbooks/README.md) | Logins, file activity, refused and banned addresses, errors and admin changes, for one server or all |

## Set it up

1. In BulletProof FTP Server, open **Settings > Logging > Events > Windows Event Log**. Failed logins, refused requests and errors are on by default. Turn on logins and file activity if you want to see them too.
2. [Deploy the template](DEPLOY.md#deploy) into your Microsoft Sentinel workspace.
3. [Add the server](DEPLOY.md#collect-the-events-of-your-servers) to the data collection rule. A server outside Azure must be connected to Azure Arc first.
4. Try a login with a wrong password. In the workspace, open **Logs** and look for it:

   ````kusto
   BPFTPEvents
   | where TimeGenerated > ago(1h)
   | project TimeGenerated, Computer, Activity, User, ClientIP, Detail
   ````
