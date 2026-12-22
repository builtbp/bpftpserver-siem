# Deploy to Microsoft Sentinel

> **Tested in Microsoft Sentinel, on 2026-12-21 and 22**, also with a real server that the Azure Monitor Agent collects events from. See [What was tested](#what-was-tested).

[`azuredeploy.json`](azuredeploy.json) installs everything in this folder into a workspace that you already have:

- The function `BPFTPEvents` and the four ASIM [parsers](parsers/README.md)
- The [analytics rules](analytics-rules/README.md), switched on: ten of them, and one more if you enter your working hours
- The [workbook](workbooks/README.md)
- A data collection rule. It tells the Azure Monitor Agent to collect the events of BulletProof FTP Server and nothing else.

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

## Deploy again

You can deploy again at any time, for example to get a newer version of these files. What to know:

- It replaces the functions, the rules, the workbook and the data collection rule. If you want to change something for yourself, change a copy with another name.
- It switches all its rules on, or all off with `enableRules=false`. Afterwards, switch off the ones you do not want.
- Enter your working hours again. Without a time zone, the template leaves the rule about admin changes as it is.
- It restarts the schedule of all rules, also of those that did not change. An alert from the minutes around the deployment can then come twice, or not at all.
- Do not delete a rule that you do not want. Switch it off. Microsoft Sentinel can [refuse the ID of a deleted rule](https://techcommunity.microsoft.com/discussions/microsoftsentinel/issue-while-deploying-sentienl-rules/4278369) for days or longer, and then the next deployment fails.

## What was tested

In a Microsoft Sentinel workspace, on 2026-12-21 and 22, with the Azure CLI:

- **First deployment.** The workspace had no function `BPFTPEvents` and had never seen the rules. This worked three times out of three, in less than a minute each time.
- **Second deployment.** It replaced everything without a conflict. Afterwards the functions, the rules, the workbook and the data collection rule in the workspace were the same as the files here.
- **Rules switched off.** With `enableRules=false`, all rules were there and switched off. The next deployment without it switched them on again.
- **Working hours.** Without a time zone, the rule about admin changes was not installed. With one, it was there, with the time zone, the hours and the days that were entered. Two later deployments without a time zone left it as it was, one of them with `enableRules=false`. A deployment with another time zone replaced it.
- **The workspace.** Its retention, daily cap and tags did not change.
- **A real server.** A Windows Server 2022 outside Azure, with the Azure Connected Machine agent 1.71 and the Azure Monitor Agent 1.47.1, was added to the data collection rule. BulletProof FTP Server wrote 898 events there. Each one arrived once, 34 seconds to 3 minutes and 19 seconds after it was written, with the same values as in the Windows log. Events of another program in the same log did not arrive.
- **While the server was connected.** After another deployment the server was still on the rule. When the agent's main process was ended, it started again, and no event was lost or came twice.
- **The link.** It opens the template in the Azure portal, with a field for the workspace and one for the rules. The form was not sent: the deployments above were done with the Azure CLI.

Not tested: a server that is a virtual machine in Azure.

For every change, [`tests/test_sentinel_deployment.py`](../tests/test_sentinel_deployment.py) checks that the template holds exactly the functions, rules and workbook in this folder, that the rules wait for the functions, and that everything goes into the workspace you name. [`build_azuredeploy.py`](tools/build_azuredeploy.py) generates the template from those files.
