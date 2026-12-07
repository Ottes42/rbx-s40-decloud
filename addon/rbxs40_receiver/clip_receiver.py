#!/usr/bin/env python3
"""
clip_receiver.py - upload sink + on-demand live snapshot for the RBX-S40 battery cam.

1) Clip/thumbnail sink (as before): the camera POSTs its newest SD event clip and
   thumbnail here on each motion wake -> /media/rbxs40 (browsable in HA Media).
   Every uploaded .mp4 also yields a sharp full-res frame: ffmpeg pulls the clip's
   first keyframe -> JPEG -> MOTION_TOPIC, so camera.rbx_s40 is sharp on motion
   (no cloud, no app, no wake needed).

       POST /upload?name=<file>     body = raw file bytes

2) On-demand live snapshot (decloud, no cloud/app): a GET telnets the camera, runs
   the packet sniffer for a few seconds and uploads the raw capture back here. The
   raw is reassembled (rbxdecode) into H.265, the first clean keyframe is decoded to
   JPEG (ffmpeg) and published to MQTT, where camera.rbx_s40 picks it up.

       GET /snapshot                triggers a capture; JPEG lands on MQTT_TOPIC

Config via env (set from add-on options in run.sh):
    CLIP_DIR CLIP_PORT CLIP_BIND CLIP_KEEP
    CAM_HOST RECV_HOST SNIFF_SECS JPEG_Q
    MQTT_HOST MQTT_PORT MQTT_USER MQTT_PASS MQTT_TOPIC MOTION_TOPIC
No auth: trusted LAN only. Pure stdlib + paho-mqtt + ffmpeg.
"""
import os, re, sys, socket, time, threading, subprocess, tempfile, http.server, socketserver
import rbx_snapshot

CLIP_DIR  = os.environ.get("CLIP_DIR", "/media/rbxs40")
CLIP_PORT = int(os.environ.get("CLIP_PORT", "8099"))
CLIP_BIND = os.environ.get("CLIP_BIND", "0.0.0.0")
CLIP_KEEP = int(os.environ.get("CLIP_KEEP", "300"))

CAM_HOST   = os.environ.get("CAM_HOST", "192.168.1.79")
RECV_HOST  = os.environ.get("RECV_HOST", "192.168.1.3")
SNIFF_SECS = int(os.environ.get("SNIFF_SECS", "7"))
JPEG_Q     = int(os.environ.get("JPEG_Q", "5"))

MQTT_HOST  = os.environ.get("MQTT_HOST", "192.168.1.3")
MQTT_PORT  = int(os.environ.get("MQTT_PORT", "1883"))
MQTT_USER  = os.environ.get("MQTT_USER", "rbxs40")
MQTT_PASS  = os.environ.get("MQTT_PASS", "")
MQTT_TOPIC = os.environ.get("MQTT_TOPIC", "rbxs40/live")       # on-demand live snapshot
MOTION_TOPIC = os.environ.get("MOTION_TOPIC", "rbxs40/snapshot")  # sharp frame from motion clip

SNAP_NAME = "snapcap.bin"          # raw capture the camera uploads for a snapshot
SAFE = re.compile(r"[^A-Za-z0-9._-]")
MAX  = 64 * 1024 * 1024

def log(*a): print(*a, flush=True)


def camrun(cmds, timeout=30):
    """Telnet the camera (root, no password), run shell cmds, wait for a sentinel."""
    s = socket.create_connection((CAM_HOST, 23), 6); s.settimeout(2)
    def drain(t):
        time.sleep(t); out=b""
        try:
            while True:
                c=s.recv(8192)
                if not c: break
                out+=c
        except OSError: pass
        return out
    try:
        drain(1.0); s.sendall(b"root\r\n"); drain(1.5)
        s.sendall(cmds.replace("\r\n","\n").encode()+b"\necho __ALLDONE__\n")
        buf=b""; t0=time.time()
        while time.time()-t0 < timeout:
            try: c=s.recv(8192)
            except socket.timeout:
                if b"__ALLDONE__" in buf: break
                continue
            if not c: break
            buf+=c
            if buf.count(b"__ALLDONE__") >= 2: break
        return buf
    finally:
        s.close()


def trigger_capture():
    """Run the sniffer on the camera and have it upload the raw capture back here."""
    cmds = (
        "rm -f /tmp/%s\n"
        "SNIFF_PORT=0 SNIFF_SECS=%d SNIFF_LOG=/tmp/%s LD_PRELOAD=/config/sniff.so busybox true\n"
        "export UP_HOST=%s UP_PORT=%d UP_FILE=/tmp/%s UP_NAME=%s\n"
        "LD_PRELOAD=/config/clipup.so busybox true\n"
    ) % (SNAP_NAME, SNIFF_SECS, SNAP_NAME, RECV_HOST, CLIP_PORT, SNAP_NAME, SNAP_NAME)
    camrun(cmds, timeout=SNIFF_SECS + 20)


def mqtt_publish_jpeg(data, topic=MQTT_TOPIC):
    import paho.mqtt.client as mqtt
    c = mqtt.Client()
    if MQTT_USER:
        c.username_pw_set(MQTT_USER, MQTT_PASS)
    c.connect(MQTT_HOST, MQTT_PORT, 20)
    c.loop_start()
    info = c.publish(topic, data, qos=1, retain=True)
    info.wait_for_publish(10)
    c.loop_stop(); c.disconnect()


def process_snapshot(rawpath):
    """Reassemble raw -> JPEG -> MQTT. Runs in a worker thread off the upload."""
    try:
        jpg = os.path.join(CLIP_DIR, "snapshot.jpg")
        sz = rbx_snapshot.snapshot_jpeg(rawpath, jpg, q=JPEG_Q)
        with open(jpg, "rb") as f:
            data = f.read()
        mqtt_publish_jpeg(data)
        log("snapshot: published %d bytes to %s" % (sz, MQTT_TOPIC))
    except Exception as e:
        log("snapshot FAILED:", repr(e))


def process_motion_clip(mp4path):
    """Extract the clip's first keyframe (full-res HEVC) -> sharp JPEG -> MQTT.
    Upgrades camera.rbx_s40 from the camera's low-res thumbnail to a sharp frame,
    cloud-free, on every motion wake. The clip already starts on an IDR."""
    fd, jpg = tempfile.mkstemp(suffix=".jpg")   # unique: concurrent clips can't clash
    os.close(fd)
    try:
        r = subprocess.run(["ffmpeg", "-v", "error", "-i", mp4path, "-frames:v", "1",
                            "-q:v", str(JPEG_Q), "-y", jpg], capture_output=True)
        if r.returncode != 0 or os.path.getsize(jpg) == 0:
            log("motion frame FAILED:", r.stderr.decode(errors="replace")[:200]); return
        with open(jpg, "rb") as f:
            data = f.read()
        mqtt_publish_jpeg(data, MOTION_TOPIC)
        log("motion: published %d bytes to %s from %s" %
            (len(data), MOTION_TOPIC, os.path.basename(mp4path)))
    except Exception as e:
        log("motion clip FAILED:", repr(e))
    finally:
        try: os.remove(jpg)
        except OSError: pass


def prune():
    if CLIP_KEEP <= 0: return
    try:
        files = [os.path.join(CLIP_DIR, f) for f in os.listdir(CLIP_DIR)]
        files = [f for f in files if os.path.isfile(f)]
        files.sort(key=lambda f: os.path.getmtime(f), reverse=True)
        for f in files[CLIP_KEEP:]:
            try: os.remove(f)
            except OSError: pass
    except OSError: pass


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def _reply(self, code, msg=b"ok"):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(msg)))
        self.end_headers()
        try: self.wfile.write(msg)
        except OSError: pass

    def do_GET(self):
        if self.path.split("?",1)[0] != "/snapshot":
            return self._reply(404, b"not found")
        # Trigger synchronously so the reply reflects whether the camera answered.
        try:
            trigger_capture()
        except Exception as e:
            log("snapshot trigger failed:", repr(e))
            return self._reply(502, b"camera unreachable")
        return self._reply(202, b"capturing")

    def do_POST(self):
        if not self.path.startswith("/upload"):
            return self._reply(404, b"not found")
        name = "clip.bin"
        if "?" in self.path:
            for kv in self.path.split("?",1)[1].split("&"):
                if kv.startswith("name="): name = kv[5:]
        name = SAFE.sub("_", os.path.basename(name)) or "clip.bin"
        try: n = int(self.headers.get("Content-Length", "0"))
        except ValueError: n = 0
        if n <= 0 or n > MAX:
            return self._reply(400, b"bad length")

        os.makedirs(CLIP_DIR, exist_ok=True)
        tmp = os.path.join(CLIP_DIR, "." + name + ".part"); got = 0
        try:
            with open(tmp, "wb") as f:
                while got < n:
                    chunk = self.rfile.read(min(65536, n - got))
                    if not chunk: break
                    f.write(chunk); got += len(chunk)
        except OSError as e:
            log("write error:", e)
            try: os.remove(tmp)
            except OSError: pass
            return self._reply(500, b"write error")
        if got != n:
            try: os.remove(tmp)
            except OSError: pass
            return self._reply(400, b"short body")

        dst = os.path.join(CLIP_DIR, name)
        os.replace(tmp, dst)
        log("saved %s (%d bytes) from %s" % (name, got, self.client_address[0]))
        prune()
        if name.startswith("snapcap"):
            threading.Thread(target=process_snapshot, args=(dst,), daemon=True).start()
        elif name.lower().endswith(".mp4"):
            threading.Thread(target=process_motion_clip, args=(dst,), daemon=True).start()
        return self._reply(200, b"ok")

    def log_message(self, *a): pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    os.makedirs(CLIP_DIR, exist_ok=True)
    log("clip_receiver -> %s  listening %s:%d (keep=%d); snapshot cam=%s -> %s" %
        (CLIP_DIR, CLIP_BIND, CLIP_PORT, CLIP_KEEP, CAM_HOST, MQTT_TOPIC))
    try:
        Server((CLIP_BIND, CLIP_PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)
