#!/bin/bash
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$HERE/../../data/public/ait_lds
ARGS=(--match 'labels/*' --match dataset.yaml)
for NAME in auth.log 'auth.log.*' syslog 'syslog.*' mail.log 'mail.log.*' openvpn.log dnsmasq.log 'audit/*' 'apache2/*' 'horde/*'; do
  ARGS+=(--match "gather/*/logs/$NAME")
done
for S in "$@"; do
  timeout 1700 python3 -I "$HERE/remote_zip.py" "https://zenodo.org/api/records/5789064/files/$S.zip/content" "${ARGS[@]}" \
    --skip 'gather/attacker*' --skip '*logstash*' --out "$OUT/$S" > "$OUT/$S.pull" 2> "$OUT/$S.pullerr" &
done
wait
tail -qn 1 "$OUT"/*.pull
