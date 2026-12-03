# Microsoft Sentinel: table and data collection rule

> **Not tested against Azure.** These files and `ngfw/integrations/siem.py` follow Microsoft's
> documentation for the Azure Monitor Logs Ingestion API. They were tested only against a local
> server that answers the same requests (`tests/integration/test_siem_connectors.py`). The project
> created no Azure resources.

CogniSecure sends alerts and audit events to a custom table, `CogniSecure_CL`, in the Log Analytics
workspace that Sentinel uses:

1. Create a data collection endpoint (DCE) in the workspace's region.
2. Create the table from `table.json`:
   `az rest --method put --url "<workspace resource ID>/tables/CogniSecure_CL?api-version=2022-10-01" --body @deploy/sentinel/table.json`
3. Deploy the rule from `dcr.json` (ARM template) with the workspace and DCE resource IDs. Its output
   `immutableId` is `SENTINEL_DCR_ID`.
4. Register a Microsoft Entra application, create a client secret, and give the application the
   **Monitoring Metrics Publisher** role on the rule (nothing else).
5. Set `SENTINEL_DCE_URL`, `SENTINEL_DCR_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and
   `AZURE_CLIENT_SECRET` (see [CONFIGURATION.md](../../docs/CONFIGURATION.md)). Keep the secret in the
   secrets file.

Columns: `TimeGenerated`, `Kind` (`alert`, `audit` or `event`), `EventType`, `Severity`, `Label`,
`Action`, `SrcIp`, `DstIp`, `DstPort`, `UserName`, `Rationale`, `Enforcement`, `Confidence`, `FlowId`
and `Detail` (the whole CogniSecure record). A test checks that these match what the connector sends.

Example hunting query:

```kusto
CogniSecure_CL
| where Kind == "alert" and Severity in ("high", "critical")
| summarize alerts = count(), types = make_set(Label) by SrcIp, bin(TimeGenerated, 1h)
| order by alerts desc
```
