#!/bin/sh
# Refreshes app/src/main/assets/public_suffix.txt (ICANN part of the Public Suffix List, MPL 2.0).
set -e
cd "$(dirname "$0")/.."
tmp=$(mktemp)
curl -fsS https://publicsuffix.org/list/public_suffix_list.dat -o "$tmp"
{ echo "// Public Suffix List, ICANN section (https://publicsuffix.org, MPL 2.0). Fetched $(date +%F) by tools/update-psl.sh."
  awk '/===BEGIN ICANN DOMAINS===/{f=1} /===END ICANN DOMAINS===/{f=0} f && !/^\/\// && NF {print $1}' "$tmp"; } > app/src/main/assets/public_suffix.txt
rm -f "$tmp"
wc -l app/src/main/assets/public_suffix.txt
