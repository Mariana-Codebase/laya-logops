#!/usr/bin/env bash
# Send one sample log per source, by syslog UDP and by HTTP.
set -euo pipefail
HOST=${HOST:-127.0.0.1}
echo '<27>Dec 16 10:00:01 mx480-core rpd[1876]: BGP_IO_ERROR_CLOSE_SESSION: BGP peer 10.1.1.2 (External AS 65010): Error event Connection reset by peer' > /dev/udp/$HOST/5515
echo '<134>Dec 16 10:00:01 lb01 haproxy[2211]: 10.0.0.5:51234 [16/Dec/2026:10:00:01.123] fe_https~ be_api/api02 0/0/1/5019/5021 503 212 - - sC-- 12/12/3/1/0 0/0 "POST /v1/payments HTTP/1.1"' > /dev/udp/$HOST/5514
curl -s -X POST http://$HOST:8000/ingest/vmanage -H 'content-type: application/json' \
  -d '{"eventname":"bfd-state-change","severity":"Critical","host-name":"vEdge-BR3","system-ip":"1.1.1.3","details":"new-state=down; color=mpls"}'; echo
curl -s -X POST http://$HOST:8000/ingest/vco -H 'content-type: application/json' \
  -d '{"event":"LINK_DEAD","severity":"ERROR","edgeName":"edge-bogota-01","message":"Link GE3 (Claro) is dead"}'; echo
