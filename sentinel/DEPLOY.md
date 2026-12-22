# Deploy to Microsoft Sentinel

> **Not yet run in Microsoft Sentinel.** This template is a draft, checked offline only, so try it in a test workspace first. [What is checked](#what-is-checked) says what that covers, and [Check in a live workspace](#check-in-a-live-workspace) says what is left.

[`azuredeploy.json`](azuredeploy.json) installs everything in this folder into a workspace that you already have, in this order:

1. The function `BPFTPEvents` and the four ASIM [parsers](parsers/README.md)
2. The seven [analytics rules](analytics-rules/README.md), switched on
3. The [workbook](workbooks/README.md)

It does not create a workspace, and it does not change the settings of yours.

## Before you start

1. You need a Log Analytics workspace with Microsoft Sentinel, and the role **Microsoft Sentinel Contributor** on its resource group.
2. The server's events must arrive in that workspace. See [Before you start](parsers/README.md#before-you-start) for the parsers.

## Deploy

Use the [Azure CLI](https://learn.microsoft.com/cli/azure/) in the root folder of this repository. The first command only shows what would change:

````
az deployment group what-if --resource-group <group> --template-file sentinel/azuredeploy.json --parameters workspace=<workspace>
az deployment group create --resource-group <group> --template-file sentinel/azuredeploy.json --parameters workspace=<workspace>
````

Or search for **Deploy a custom template** in the Azure portal, choose **Build your own template in the editor** and load the file.

| Parameter | Default | Meaning |
| --- | --- | --- |
| `workspace` | none | The name of the workspace. It must be in the resource group that you deploy to. |
| `enableRules` | `true` | With `false`, the rules are installed but switched off. |
| `location` | the region of the resource group | The Azure region that stores the workbook. |

If a rule fails because it does not know `BPFTPEvents`, wait 15 minutes and deploy again. A new function [usually takes 10 to 15 minutes](https://github.com/Azure/Azure-Sentinel/blob/master/Parsers/Teams_parser.txt) before queries can use it. The workbook comes last, so it is missing until every rule is installed.

The template cannot do one thing for you: Microsoft's own ASIM parsers find the new ones only after you [add a line for each](parsers/README.md#install-the-asim-parsers), as steps 2 and 3 there describe.

## Deploy again

You can deploy again at any time, for example to get a newer version of these files. What to know:

- It replaces the functions, the rules and the workbook. If you want to change one of them, change a copy with another name.
- It switches all seven rules on, or all off with `enableRules=false`. Afterwards, switch off the ones you do not want.
- Do not delete a rule that you do not want. Switch it off. Microsoft Sentinel can [refuse the ID of a deleted rule](https://techcommunity.microsoft.com/discussions/microsoftsentinel/issue-while-deploying-sentienl-rules/4278369) for days or longer, and then the next deployment fails.

## What is checked

[`tests/test_sentinel_deployment.py`](../tests/test_sentinel_deployment.py) checks that the template holds exactly the functions, rules and workbook in this folder, in the right order, and puts them in the workspace you name. [`build_azuredeploy.py`](tools/build_azuredeploy.py) generates the template from those files.

The template was also checked with Microsoft's tools and documentation, without a connection to Azure:

- It passes every check of the [ARM template test toolkit](https://github.com/Azure/arm-ttk).
- The [Bicep CLI](https://github.com/Azure/bicep) 0.50.24 knows every property and its type, except `eTag` in the functions. Microsoft's own templates have `eTag` in the same place. It lets a deployment replace a function that exists.
- Values that come from a fixed list, such as severities and entity types, are in the [template reference](https://learn.microsoft.com/azure/templates/microsoft.securityinsights/alertrules).

## Check in a live workspace

These points cannot be proved offline.

1. **The first deployment.** `what-if` should list 13 new resources and no other change. After the deployment, note which rules failed, if any, and deploy again after 15 minutes.
2. **The second deployment.** It should succeed too, and replace the functions, rules and workbook without a conflict.
3. **The functions take their parameters.** This should return failed logins:

   ````kusto
   vimAuthenticationBuiltBPBulletProofFTPServer(starttime=ago(1d), endtime=now(), eventresult='Failure')
   ````

4. **Everything is where you expect it.** **Analytics** should show seven active rules with names that start with "BulletProof FTP Server". The workbook should be under **Threat management > Workbooks > My workbooks**.
5. **Rules off.** Deploy with `enableRules=false`. All seven rules should be there, switched off.
