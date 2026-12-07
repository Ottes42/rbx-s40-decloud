# rbx-s40-decloud

Take the **RBX-S40** battery camera (Ubia/UBox cloud, Ingenic T31Z + TUTK P2P) off the
cloud and into **Home Assistant** — including a sharp, full-resolution **live snapshot on
demand, decoded locally from the camera's own P2P stream**, no cloud and no app in the loop.

Built on and crediting **[michelostojski/cg721-decloud](https://github.com/michelostojski/cg721-decloud)**
(same hardware family, `addx` variant). This repo adds the `ubia` variant: the P2P crypto
crack, the stream reassembly, a drop-free capture fix, the HA snapshot pipeline, and
research toward a full live client.

> **For cameras you own.** This interoperates with a camera's own firmware and P2P SDK
> for local use. It contains **no vendor binaries, no firmware, and no captured footage** —
> only our own code and reverse-engineering notes.

## What works

- **`camera.rbx_s40_live`** — a sharp 2304×1296 snapshot pulled on demand straight from the
  P2P stream, decrypted and reassembled locally, published over MQTT. End-to-end verified
  on real hardware.
- **`camera.rbx_s40`** — a sharp 2304×1296 frame **on every motion**, pulled locally
  from the first keyframe of the full-res clip the camera records and uploads on each
  wake. No cloud, no app, no wake trickery — motion already wakes the camera.
- **Event clips** land in the HA Media panel (`Local Media → rbxs40`).
- Fully local: the camera's cloud is not in the media path on-LAN.

**Limitation:** the *on-demand* `camera.rbx_s40_live` trigger needs the camera **awake
with an active stream** (battery cam — the Linux side sleeps hard). The motion snapshot
above has no such limit — it rides the camera's own motion wake. A cloud-free *on-demand*
wake (`lanwakeupreq`) looks impractical on this hardware; see the RE notes for why.

## How it works

```
camera (root)                         HA add-on "rbxs40_receiver"            Home Assistant
┌───────────────┐   HTTP GET /snapshot ┌──────────────────────────┐
│ sniff.so      │◀────── telnet ───────│ 1. telnet cam, run sniffer│
│ (AF_PACKET,   │                      │ 2. receive raw capture    │
│  drop-free)   │─── clipup.so POST ──▶│ 3. rbxdecode: decrypt +   │
└───────────────┘   raw UDP capture    │    reassemble → H.265     │
                                       │ 4. ffmpeg: first IDR→JPEG │── MQTT rbxs40/live ──▶ camera.rbx_s40_live
                                       └──────────────────────────┘
```

The crypto (affine 16-byte block over a hardcoded TUTK key) and the sub-fragment framing
are fully reversed and implemented in dependency-free Python — see
**[`docs/REVERSE_ENGINEERING.md`](docs/REVERSE_ENGINEERING.md)** for the whole story.

## Layout

| Path | What |
|---|---|
| `camera/` | device-side MIPS code: `sniff.c` (drop-free sniffer), `clipup.c`, `mqttpub.c`, `h264tee.c`, `build.sh`, `app.sh` |
| `addon/rbxs40_receiver/` | Home Assistant add-on: capture trigger + decode pipeline + MQTT publish |
| `addon/.../rbxdecode.py` | pure-Python p4p decrypt + depacketize (the core) |
| `addon/.../decode_tables.pkl` | extracted affine crypto tables |
| `protocol/` | p4p client research (`RBX_CLIENT_REPORT.md`, qemu bring-up sources) |
| `homeassistant/` | HA package (entities + rest_command) and dashboard view |
| `docs/REVERSE_ENGINEERING.md` | full RE write-up |

## Quick start

1. **Flash** the base decloud firmware (see cg721-decloud) so `telnetd` comes up at boot.
2. **Build** the camera `.so`s: put the device's own uClibc libs in `camera/camlib/`
   (pulled from `/lib` on the camera — not shipped here) and run `camera/build.sh`.
   Copy `sniff.so`, `clipup.so`, `mqttpub.so` to `/config` on the camera.
3. **Install** `addon/rbxs40_receiver` as a local HA add-on; set its options
   (camera/broker host, MQTT user+password). It receives clips and serves `/snapshot`.
4. **Add** `homeassistant/packages/claude_rbxs40.yaml` to your packages and the dashboard
   view; reload. Press *"Neues Live-Bild holen"* (while the camera is awake) for a snapshot.

## Credits & license

Base and inspiration: **michelostojski/cg721-decloud**. MIT licensed — see `LICENSE`.
