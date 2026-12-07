#!/bin/sh
CONFIG=/data/options.json
getopt() { python3 -c "import json;print(json.load(open('$CONFIG')).get('$1','$2'))" 2>/dev/null || echo "$2"; }

export CLIP_DIR=/media/rbxs40
export CLIP_PORT="$(getopt port 8099)"
export CLIP_KEEP="$(getopt keep 300)"
export CAM_HOST="$(getopt cam_host 192.168.1.79)"
export RECV_HOST="$(getopt recv_host 192.168.1.3)"
export SNIFF_SECS="$(getopt sniff_secs 7)"
export JPEG_Q="$(getopt jpeg_q 5)"
export MQTT_HOST="$(getopt mqtt_host 192.168.1.3)"
export MQTT_PORT="$(getopt mqtt_port 1883)"
export MQTT_USER="$(getopt mqtt_user rbxs40)"
export MQTT_PASS="$(getopt mqtt_pass '')"
export MQTT_TOPIC="$(getopt mqtt_topic rbxs40/snapshot)"

# Mirror RE-Artefakte (Dumps/Module, NICHT die Clips) nach /share fuer Analyse
mkdir -p /share/rbxs40
for p in /media/rbxs40/*.log /media/rbxs40/*.ko /media/rbxs40/*.tar /media/rbxs40/*.bin; do
  [ -f "$p" ] && cp -f "$p" /share/rbxs40/ 2>/dev/null
done
echo "[rbxs40_receiver] :$CLIP_PORT -> /media/rbxs40 (keep=$CLIP_KEEP); snapshot GET /snapshot -> MQTT $MQTT_TOPIC"
exec python3 /clip_receiver.py
