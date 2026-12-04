#!/usr/bin/env bash
# Remove everything azure-setup.sh created. Run it in Azure Cloud Shell. The resource group itself is kept.
#   RG=CogniSec_group bash azure-teardown.sh
set -uo pipefail
RG="${RG:?set RG to your resource group}"
WS="${WS:-cognisecure-law}"; DCE="${DCE:-cognisecure-dce}"; DCR="${DCR:-cognisecure-dcr}"; APP="${APP:-cognisecure-sentinel-ingest}"
APPID="$(az ad app list --display-name "$APP" --query '[0].appId' -o tsv)"
[ -n "$APPID" ] && az ad app delete --id "$APPID" && echo "deleted application $APP"
az monitor data-collection rule delete -g "$RG" -n "$DCR" --yes && echo "deleted rule $DCR"
az monitor data-collection endpoint delete -g "$RG" -n "$DCE" --yes && echo "deleted endpoint $DCE"
# --force deletes the workspace at once instead of keeping it recoverable for 14 days
az monitor log-analytics workspace delete -g "$RG" -n "$WS" --force --yes && echo "deleted workspace $WS (and Sentinel on it)"
rm -f "$HOME/cognisecure-sentinel.env"
