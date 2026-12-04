#!/usr/bin/env bash
# Microsoft Sentinel test setup for CogniSecure. Run it in Azure Cloud Shell (Bash), not on the gateway.
#
# Creates, in an existing resource group: a Log Analytics workspace with Microsoft Sentinel, the custom
# table CogniSecure_CL, a data collection endpoint and rule, and a Microsoft Entra application that may
# only send logs to that rule. It writes the connection settings, including the application's secret,
# to ~/cognisecure-sentinel.env (readable only by you) and never prints the secret.
#
#   RG=CogniSec_group LOC=eastasia bash azure-setup.sh
#
# Cost: new Sentinel workspaces get a 31-day free trial (10 GB a day), and this test sends a few
# kilobytes. Remove everything afterwards with azure-teardown.sh.
set -euo pipefail
RG="${RG:?set RG to your resource group}"; LOC="${LOC:-$(az group show -n "$RG" --query location -o tsv)}"
WS="${WS:-cognisecure-law}"; DCE="${DCE:-cognisecure-dce}"; DCR="${DCR:-cognisecure-dcr}"; APP="${APP:-cognisecure-sentinel-ingest}"
OUT="$HOME/cognisecure-sentinel.env"
echo "== resource group $RG in $LOC"
for p in Microsoft.OperationalInsights Microsoft.OperationsManagement Microsoft.SecurityInsights Microsoft.Insights; do
  az provider register -n "$p" --wait >/dev/null
done

echo "== Log Analytics workspace $WS"
az monitor log-analytics workspace create -g "$RG" -n "$WS" -l "$LOC" --retention-time 30 -o none
WSID="$(az monitor log-analytics workspace show -g "$RG" -n "$WS" --query id -o tsv)"
WSCUST="$(az monitor log-analytics workspace show -g "$RG" -n "$WS" --query customerId -o tsv)"

echo "== Microsoft Sentinel on $WS"
az rest --method put -o none \
  --url "https://management.azure.com$WSID/providers/Microsoft.SecurityInsights/onboardingStates/default?api-version=2024-03-01" \
  --body '{"properties": {}}'

echo "== table CogniSecure_CL"
az monitor log-analytics workspace table create -g "$RG" --workspace-name "$WS" -n CogniSecure_CL --retention-time 30 -o none \
  --columns TimeGenerated=datetime Kind=string EventType=string Severity=string Label=string Action=string SrcIp=string DstIp=string DstPort=int UserName=string Rationale=string Enforcement=string Confidence=real FlowId=string Detail=dynamic

echo "== data collection endpoint $DCE"
az monitor data-collection endpoint create -g "$RG" -n "$DCE" -l "$LOC" --public-network-access Enabled -o none
DCEID="$(az monitor data-collection endpoint show -g "$RG" -n "$DCE" --query id -o tsv)"
DCEURL="$(az monitor data-collection endpoint show -g "$RG" -n "$DCE" --query logsIngestion.endpoint -o tsv)"

echo "== data collection rule $DCR"
RULE="$(mktemp)"
cat > "$RULE" <<'JSON'
{
  "location": "__LOC__",
  "properties": {
    "dataCollectionEndpointId": "__DCE__",
    "streamDeclarations": {
      "Custom-CogniSecure_CL": {
        "columns": [
          {
            "name": "TimeGenerated",
            "type": "datetime"
          },
          {
            "name": "Kind",
            "type": "string"
          },
          {
            "name": "EventType",
            "type": "string"
          },
          {
            "name": "Severity",
            "type": "string"
          },
          {
            "name": "Label",
            "type": "string"
          },
          {
            "name": "Action",
            "type": "string"
          },
          {
            "name": "SrcIp",
            "type": "string"
          },
          {
            "name": "DstIp",
            "type": "string"
          },
          {
            "name": "DstPort",
            "type": "int"
          },
          {
            "name": "UserName",
            "type": "string"
          },
          {
            "name": "Rationale",
            "type": "string"
          },
          {
            "name": "Enforcement",
            "type": "string"
          },
          {
            "name": "Confidence",
            "type": "real"
          },
          {
            "name": "FlowId",
            "type": "string"
          },
          {
            "name": "Detail",
            "type": "dynamic"
          }
        ]
      }
    },
    "destinations": {
      "logAnalytics": [
        {
          "workspaceResourceId": "__WS__",
          "name": "sentinelWorkspace"
        }
      ]
    },
    "dataFlows": [
      {
        "streams": [
          "Custom-CogniSecure_CL"
        ],
        "destinations": [
          "sentinelWorkspace"
        ],
        "transformKql": "source",
        "outputStream": "Custom-CogniSecure_CL"
      }
    ]
  }
}
JSON
sed -i "s|__LOC__|$LOC|; s|__DCE__|$DCEID|; s|__WS__|$WSID|" "$RULE"
az rest --method put -o none --url "https://management.azure.com/subscriptions/$(az account show --query id -o tsv)/resourceGroups/$RG/providers/Microsoft.Insights/dataCollectionRules/$DCR?api-version=2023-03-11" --body @"$RULE"
rm -f "$RULE"
DCRID="$(az monitor data-collection rule show -g "$RG" -n "$DCR" --query id -o tsv)"
DCRIMM="$(az monitor data-collection rule show -g "$RG" -n "$DCR" --query immutableId -o tsv)"

echo "== Microsoft Entra application $APP (may only publish to this rule)"
APPID="$(az ad app create --display-name "$APP" --query appId -o tsv)"
az ad sp show --id "$APPID" >/dev/null 2>&1 || az ad sp create --id "$APPID" -o none
TENANT="$(az account show --query tenantId -o tsv)"
( umask 077
  SECRET="$(az ad app credential reset --id "$APPID" --display-name cognisecure --years 1 --query password -o tsv --only-show-errors)"
  printf '%s\n' "SENTINEL_DCE_URL=$DCEURL" "SENTINEL_DCR_ID=$DCRIMM" "SENTINEL_STREAM=Custom-CogniSecure_CL" \
    "AZURE_TENANT_ID=$TENANT" "AZURE_CLIENT_ID=$APPID" "AZURE_CLIENT_SECRET=$SECRET" "SENTINEL_WORKSPACE_CUSTOMER_ID=$WSCUST" > "$OUT" )
for i in 1 2 3 4 5 6; do   # a new service principal can take a minute to appear everywhere
  az role assignment create --assignee "$APPID" --role "Monitoring Metrics Publisher" --scope "$DCRID" -o none 2>/dev/null && break
  sleep 20
done
echo
echo "Done. Settings (with the secret) are in $OUT, readable only by you. The secret was not printed."
echo "Download that file (Manage files > Download), then delete it here: rm $OUT"
echo "Permissions can take up to 30 minutes to apply. Workspace ID for queries: $WSCUST"
