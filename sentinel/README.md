# Microsoft Sentinel

Send BulletProof FTP Server's Windows events to Microsoft Sentinel with the Azure Monitor Agent. One template installs the parsers, eleven detection rules and a workbook.

[The Microsoft Sentinel page](https://bpftpserver.com/docs/siem/sentinel) on our site has the same steps, and a list of all events and values.

> **Tested with a real server, on 2026-12-22.** The Azure Monitor Agent collected 898 events from a Windows Server 2022 outside Azure. Each arrived once, with the values that the server wrote. A login, an upload, a download and a login with a wrong password were there for FTP, FTPS and SFTP, and the seven rules for the events of that build raised their alerts.
>
> - The server was a test build, newer than 2027.0.0.1 BETA. Events of that beta were tested too, but they were put into the workspace by hand.
> - Each page below says what was tested, and how.

| Page | What you get |
| --- | --- |
| [Template](DEPLOY.md) | Installs everything below into your workspace, and a data collection rule for this server's events only |
| [Parsers](parsers/README.md) | A function that gives every value of an event its own column, and parsers for ASIM, Microsoft Sentinel's common set of field names |
| [Analytics rules](analytics-rules/README.md) | The [Sigma rules](../sigma/) for Microsoft Sentinel: brute force, password spray, mass download, mass delete, banned addresses, limited mode, FTPS and SFTP errors, and a log output that stopped. Three more rules alert on a login from a new country, on an admin change outside your working hours, and when the heartbeats of a server stop |
| [Workbook](workbooks/README.md) | Logins, file activity, refused and banned addresses, errors, log outputs and admin changes, for one server or all |

## Set it up

1. In BulletProof FTP Server, open **Settings > Logging > Events > Windows Event Log**. Failed logins, refused requests and errors are on by default. Turn on logins and file activity if you want to see them too.
2. [Deploy the template](DEPLOY.md#deploy) into your Microsoft Sentinel workspace.
3. [Add the server](DEPLOY.md#collect-the-events-of-your-servers) to the data collection rule. A server outside Azure must be connected to Azure Arc first.
4. Try a login with a wrong password. In the workspace, open **Logs** and look for it. An event can take a few minutes to arrive:

   ````kusto
   BPFTPEvents
   | where TimeGenerated > ago(1h)
   | project TimeGenerated, Computer, Activity, User, ClientIP, Detail
   ````

## Without an agent

> **Tested with a real server, on 2026-12-23.** It was a test build. 1,582 events were compared with the server's own log: each arrived once, with the same values. Log shipping needs the Enterprise edition or the trial, in a server build later than 2027.0.0.1 BETA. No build that you can download has it yet.

The server can also send its log straight to Azure, without Azure Arc and without the Azure Monitor Agent. The template, the rules and the workbook are the same. See [log shipping](DEPLOY.md#without-an-agent-log-shipping).

## Azure portal or Defender portal

Microsoft is moving Microsoft Sentinel from the Azure portal to the [Microsoft Defender portal](https://learn.microsoft.com/azure/sentinel/microsoft-sentinel-defender-portal). The workbook was looked at in both, and the rules, their incidents and the function `BPFTPEvents` in the Defender portal. For a new workspace the Azure portal can already say that a page has moved, with a link to the same page in the Defender portal.

| To open | Azure portal | Defender portal |
| --- | --- | --- |
| The workbook | **Microsoft Sentinel > Threat management > Workbooks** | The same. Or **Dashboards & reports > Workbooks**, in Microsoft's newer menu |
| The rules | **Microsoft Sentinel > Configuration > Analytics** | The same. Or **Investigation & response > Detection > Analytics** |
| A search, such as the one above | **Logs** in the workspace | **Investigation & response > Advanced hunting** |

The Defender portal can hide the incidents of these rules at first: see [Alerts in the Defender portal](analytics-rules/README.md#alerts-in-the-defender-portal).
