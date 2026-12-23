# Deploy to Microsoft Sentinel

> **Tested in Microsoft Sentinel, on 2026-12-21 to 23**, also with real servers: one that the Azure Monitor Agent collects events from, and one that sends its log itself. See [What was tested](#what-was-tested).

[`azuredeploy.json`](azuredeploy.json) installs everything in this folder into a workspace that you already have:

- The function `BPFTPEvents` and the four ASIM [parsers](parsers/README.md)
- The [analytics rules](analytics-rules/README.md), switched on: ten of them, and one more if you enter your working hours
- The [workbook](workbooks/README.md)
- A data collection rule. It tells the Azure Monitor Agent to collect the events of BulletProof FTP Server and nothing else.
- Only if you ask for it: a table, a second data collection rule and four more parsers, for a server that [sends its log itself](#without-an-agent-log-shipping)

It does not create a workspace, and it does not change the settings of yours.

## Before you start

1. You need a Log Analytics workspace with Microsoft Sentinel.
2. You need two roles on its resource group: **Microsoft Sentinel Contributor** for the functions, the rules and the workbook, and **Monitoring Contributor** for the data collection rule. The role **Contributor** covers both.
3. Did you install any of these files by hand before? Then delete your functions, rules and workbook first. The template does not find them, and installs its own next to them. With two functions of the same name, every query that uses the name fails, also the queries of the rules. With two copies of a rule, every alert comes twice.

## Deploy

Open [the template in the Azure portal](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fbuiltbp%2Fbpftpserver-siem%2Fmain%2Fsentinel%2Fazuredeploy.json), choose the resource group of your workspace, enter the name of the workspace, and create it. Enter your time zone and your working hours too if you want an alert for [admin changes outside working hours](analytics-rules/README.md#admin-changes-outside-working-hours).

Or use the [Azure CLI](https://learn.microsoft.com/cli/azure/) in the root folder of this repository. The first command only shows what would change:

````
az deployment group what-if --resource-group RESOURCE-GROUP --template-file sentinel/azuredeploy.json --parameters workspace=WORKSPACE
az deployment group create --resource-group RESOURCE-GROUP --template-file sentinel/azuredeploy.json --parameters workspace=WORKSPACE
````

| Parameter | Default | Meaning |
| --- | --- | --- |
| `workspace` | none | The name of the workspace. It must be in the resource group that you deploy to. |
| `enableRules` | `true` | With `false`, the rules are installed but switched off. |
| `workingTimeZone` | empty | Your time zone, for the rule about admin changes. It is a name from [Microsoft's list](https://learn.microsoft.com/kusto/query/timezone), such as `America/New_York` or `Europe/Berlin`. Without one, this rule is not installed. |
| `workingHoursStart` | `08:00` | When your working day starts, in steps of half an hour |
| `workingHoursEnd` | `18:00` | When it ends. An end before the start is on the next day. |
| `workingDays` | `Monday to Friday` | Or `Monday to Saturday`, `Sunday to Thursday` or `Every day` |
| `logShipping` | `false` | With `true`, also what a server needs that [sends its log itself](#without-an-agent-log-shipping) |

If a rule fails because it does not know `BPFTPEvents`, deploy again a few minutes later. That did not happen in our tests, but a workspace needs a moment to learn a new function.

The template cannot do one thing for you: Microsoft's own ASIM parsers find the new ones only after you [add a line for each](parsers/README.md#install-the-asim-parsers), as steps 2 and 3 there describe.

## Collect the events of your servers

The data collection rule collects nothing until you add a server to it.

You need two roles on the resource group of the server: **Azure Connected Machine Resource Administrator** to connect it and to install the agent, and **Monitoring Contributor** to add it to the rule. The role **Contributor** covers both. For a virtual machine in Azure, the first one is **Virtual Machine Contributor**.

1. Connect the server to [Azure Arc](https://learn.microsoft.com/azure/azure-arc/servers/overview), unless it is a virtual machine in Azure. In the Azure portal that is **Azure Arc > Machines > Onboard/Create > Onboard existing machines**. The form there also connects SQL Server unless you clear **Connect SQL Server**.
2. In the Azure portal, open **Monitor > Data Collection Rules**. On the tab **Data collection rules**, open `bpftpserver-events-WORKSPACE`. It ends in the name of your workspace. A name with more than 45 characters is cut, and a code follows it.
3. Open **Configuration > Resources**, choose **Add**, check the server and choose **Apply**. Azure installs the Azure Monitor Agent on it. The server does not need a restart.

The first events are there after about ten minutes, and later ones within a few minutes.

Does another data collection rule already send the Application log of that server to the same workspace? Then use only one of the two. With both, [every event arrives twice](https://learn.microsoft.com/azure/azure-monitor/vm/data-collection#duplicate-data-warning), and the analytics rules count it twice.

Which events the server writes is a setting of the server. See [Before you start](parsers/README.md#before-you-start) for the parsers.

## Without an agent: log shipping

> **Tested with a real server, on 2026-12-23.** It was a test build: see [What was tested](#what-was-tested). Log shipping needs the Enterprise edition or the trial, in a server build later than 2027.0.0.1 BETA. No build that you can download has it yet.

The server can send its log to Azure itself. Then it needs neither Azure Arc nor the Azure Monitor Agent. The events go into a table of their own, `BPFTPServer_CL`. The rules, the workbook and `BPFTPEvents` read that table too. The events are also smaller on your Azure bill: a finished download counted as 0.4 KB in our tests, and as 1.6 KB with the agent.

Use only one of the two ways for a server. With both, every event is there twice, and the analytics rules count it twice.

1. Deploy the template with `logShipping=true`. You need one more role for it, on the resource group of the workspace: **Log Analytics Contributor**, because the template makes a table. The role **Contributor** covers it too.
2. Open **Outputs** in the finished deployment. It has the values that the server asks for:

   | Output | What it is |
   | --- | --- |
   | `ingestionAddress` | The address that the server sends to. It belongs to the new data collection rule. |
   | `dataCollectionRuleId` | The ID of that rule. It starts with `dcr-`. |
   | `tenantId` | The ID of your Microsoft Entra tenant |
   | `streamName` | The name that the rule has for these records. The server already knows it. |
   | `dataCollectionRuleName` | The name of that rule. You need it in step 4. It starts with `bpftpserver-logs-`. |

   With the Azure CLI:

   ````
   az deployment group show --resource-group RESOURCE-GROUP --name azuredeploy --query properties.outputs
   ````

3. Make an identity for the server. In the Azure portal, open **Microsoft Entra ID > App registrations > New registration** and enter a name. Leave the redirect URI empty. Note the **Application (client) ID**. Then open **Certificates & secrets**, choose **New client secret**, and copy its **Value**: Azure shows it only once. Note the day on which it expires too. From then on the server cannot send until you enter a new one. Is **New registration** not allowed for you? Then ask the administrator of your Microsoft Entra tenant.
4. Allow this app to send to the rule. Open **Monitor > Data Collection Rules** and there the rule with the name from the output `dataCollectionRuleName`. Under **Access control (IAM)**, give the app the role **Monitoring Metrics Publisher**. With this role, on this rule only, it can send records to the rule. It cannot read your logs. It can take up to 30 minutes until the role works. To give it, you need the role **Role Based Access Control Administrator** or **Owner** yourself.
5. In BulletProof FTP Server, open **Settings > Logging > Log Shipping**. For **Send to**, choose **Microsoft Sentinel (Azure Monitor)**, and enter:

   | In the server | What to enter |
   | --- | --- |
   | Logs ingestion address | The output `ingestionAddress` |
   | Directory (tenant) ID | The output `tenantId` |
   | Application (client) ID | The ID from step 3 |
   | Client secret | The value from step 3 |
   | Data collection rule ID | The output `dataCollectionRuleId` |
   | Stream | Leave it as it is |

   The server must reach the ingestion address and `login.microsoftonline.com` on port 443. If it needs a proxy for that, enter it on the same page, under **Proxy (Optional)**.

   Choose **Send a Test Event**. If Azure takes it, turn on **Send the log events to this collector** and save. If not, the page says why.
6. Wait a few minutes. Then look for your server in the workspace, under **Logs**. The test event has the number 8006:

   ````kusto
   BPFTPServer_CL
   | summarize Events = count(), TestEvents = countif(event_id == 8006), Newest = max(TimeGenerated) by computer
   ````

   Do look, even if the server says that all is well. Azure accepts a request before it reads the records in it, so the server cannot know what became of them. If nothing arrives, open the data collection rule and then **Metrics**. **Logs Ingestion Requests per Min** shows whether requests arrive, and **Logs Transform Errors per Min** whether Azure could not read them.

[Microsoft's tutorial](https://learn.microsoft.com/azure/azure-monitor/logs/tutorial-logs-ingestion-portal) shows steps 3 and 4 with pictures.

If the server cannot send later, it cannot tell you here. It says so in its other logs and under **Settings > Logging > Log Health**, and the analytics rule for missing heartbeats raises an alert after 30 minutes. Until it can send again, the server keeps up to 50,000 events or 64 MB in memory. More than that are lost, and so is what still waits when the server stops. If no event may be missing, use the agent: then the events wait in the Windows Event Log.

Several servers can use the same rule and the same app. With an app for each server, you can lock out one of them without the others: take the role away from its app. In our tests, Azure went on accepting events for up to 21 minutes after that.

**Which events the server sends** is set under **Settings > Logging > Events**, in the list **File Logging**. The list for the Windows Event Log does not count here. All rows are on by default, so logins, uploads, downloads and deletes arrive without a change. A busy server sends a lot of events this way, and Microsoft charges for each GB. A row that you turn off is missing in the server's own log files too. To leave out events only here, use the tab **Rules for Each Output** on the same page.

The table gets the events only. On the page of the server, leave **Also send the lines without an event ID** off. The rule leaves such lines out, for example the commands of a client, so they would only use your connection. What is different from the events that the agent collects is in the [notes on the parsers](parsers/README.md#events-that-the-server-sent-itself).

## Deploy again

You can deploy again at any time, for example to get a newer version of these files. What to know:

- It replaces the functions, the rules, the workbook and the data collection rule. If you want to change something for yourself, change a copy with another name.
- It switches all its rules on, or all off with `enableRules=false`. Afterwards, switch off the ones you do not want.
- Enter your working hours again. Without a time zone, the template leaves the rule about admin changes as it is.
- Enter `logShipping=true` again if you use it. Without it, the template leaves the table, its data collection rule and its parsers as they are. Either way, the address, the ID and the role of the app stay the same, so nothing changes for the server.
- It restarts the schedule of all rules, also of those that did not change. An alert from the minutes around the deployment can then come twice, or not at all. The two rules that run once an hour can repeat an alert of the last hour.
- Do not delete a rule that you do not want. Switch it off. Microsoft Sentinel can [refuse the ID of a deleted rule](https://techcommunity.microsoft.com/discussions/microsoftsentinel/issue-while-deploying-sentienl-rules/4278369) for days or longer, and then the next deployment fails.

## What was tested

In a Microsoft Sentinel workspace, on 2026-12-21 to 23, with the Azure CLI:

- **First deployment.** The workspace had no function `BPFTPEvents` and had never seen the rules. This worked three times out of three, in less than a minute each time.
- **Second deployment.** It replaced everything without a conflict. Afterwards the functions, the rules, the workbook and the data collection rule in the workspace were the same as the files here.
- **Rules switched off.** With `enableRules=false`, all rules were there and switched off. The next deployment without it switched them on again.
- **Working hours.** Without a time zone, the rule about admin changes was not installed. With one, it was there, with the time zone, the hours and the days that were entered. Two later deployments without a time zone left it as it was, one of them with `enableRules=false`. A deployment with another time zone replaced it.
- **The workspace.** Its retention, daily cap and tags did not change.
- **A real server.** A Windows Server 2022 outside Azure, with the Azure Connected Machine agent 1.71 and the Azure Monitor Agent 1.47.1, was added to the data collection rule. BulletProof FTP Server wrote 898 events there. Each one arrived once, 34 seconds to 3 minutes and 19 seconds after it was written, with the same values as in the Windows log. Events of another program in the same log did not arrive.
- **While the server was connected.** After another deployment the server was still on the rule. When the agent's main process was ended, it started again, and no event was lost or came twice.
- **The link.** It opens the template in the Azure portal, with a field for each parameter in the table above, except `logShipping`, which is newer. The form was not sent: the deployments above were done with the Azure CLI.
- **Log shipping, with a script in place of the server.** With `logShipping=true`, the table, the data collection rule and the parsers were there, and every output had its value. The script sent more than 1,000 made-up records to the address, with a user account that had the role from step 4. The first ones were there after 2 to 3 minutes, and every valid record had the values that were sent. Two later deployments, one of them without `logShipping`, kept the address, the ID, the role, and a retention that we had set for the table. Where none of this was there yet, a deployment without `logShipping` made none of it.
- **Log shipping, with a real server.** On 2026-12-23 a test build ran on Windows 10 and sent its log to Azure. It signed in as an app that had only the role from step 4, on this one rule. The app, its secret and its role were made with the Azure CLI, not in the portal. The server ran nine times with different settings, while FTP, FTPS and SFTP clients logged in, transferred files and made mistakes. Its own JSON log had 1,582 events that it had to send. Each of them arrived once, with the same values. Unless an event had to wait, it was usually there within 10 seconds. The slowest one took 30. One run took almost two hours, longer than the 60 minutes for which one sign-in is good. Another one went through a proxy that asks for a name and a password.
- **Wrong settings.** With a wrong client secret, and with a wrong rule ID, the settings page and the server's log said which of the two it was. With the right value, everything that had waited arrived.
- **An app without its role.** After we took the role away, Azure went on accepting events for 21 minutes. 25 minutes after we took it, the server's log said that the app may not write to the rule. When the role was back, Azure needed 15 minutes to accept events again. Then everything that had waited arrived, and nothing was lost.

Not tested: a server that is a virtual machine in Azure.

For every change, [`tests/test_sentinel_deployment.py`](../tests/test_sentinel_deployment.py) checks that the template holds exactly the functions, rules and workbook in this folder, that the rules wait for the functions, and that everything goes into the workspace you name. [`build_azuredeploy.py`](tools/build_azuredeploy.py) generates the template from those files.
