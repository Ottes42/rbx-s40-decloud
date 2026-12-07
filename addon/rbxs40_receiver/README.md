# RBX-S40 Clip Receiver (Home Assistant add-on)

Receives the camera's event clips/thumbnails **and** makes on-demand live snapshots.

- `GET /snapshot` → telnets the camera, runs the sniffer, pulls the raw capture back,
  reassembles + decodes the first keyframe to JPEG, publishes it to MQTT (`mqtt_topic`,
  default `rbxs40/live`) where `camera.rbx_s40_live` picks it up.
- `POST /upload?name=<file>` → clip/thumbnail sink → `/media/rbxs40`.

Options: `cam_host`, `recv_host`, `sniff_secs`, `jpeg_q`, `mqtt_host/port/user/pass/topic`.
Set the MQTT password in the add-on options (never commit it). Trusted-LAN only (no auth).

Core decoder: `rbxdecode.py` (+ `decode_tables.pkl`) and `rbx_snapshot.py` — pure Python,
needs only `ffmpeg` and `paho-mqtt` (installed by the Dockerfile).
