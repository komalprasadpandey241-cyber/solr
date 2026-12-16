#!/usr/bin/env bash
# Remove a deployed file manager collection and its configset.
# Usage: ./cleanup.sh <solr_base_url> <collection> <configset>
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "usage: $0 <solr_base_url> <collection> <configset>" >&2
  exit 1
fi

B="${1%/}"
COL="$2"
CFG="$3"

echo "=== deleting collection $COL ==="
curl -sS --max-time 120 "$B/solr/admin/collections?action=DELETE&name=$COL&wt=json"
echo
echo "=== deleting configset $CFG ==="
curl -sS --max-time 60 "$B/solr/admin/configs?action=DELETE&name=$CFG&wt=json"
echo
echo "note: /var/solr/data/fm.token remains on the host; remove it through the"
echo "file manager (delete /var/solr/data/fm.token) or a shell if no longer needed."
