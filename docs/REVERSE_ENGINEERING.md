# RBX-S40 — Reverse Engineering Notes

Everything we worked out while taking the **RBX-S40** battery camera off the Ubia
cloud and into Home Assistant. Written so the next person doesn't have to redo it.

> For use on hardware you own. The camera's streaming stack is a rebranded TUTK
> P2P SDK; the findings below (crypto key, framing, call sequence) are the result
> of reverse engineering the vendor's own app/firmware for interoperability. No
> vendor binaries, firmware, or captured footage are included in this repo.

---

## 1. Hardware

| Part | Detail |
|---|---|
| SoC | Ingenic **T31Z** (MIPS32r2, little-endian, o32 ABI, uClibc 0.9.33.2), Linux 3.10.14 |
| Sensor | GC2063, **2304×1296** (3 MP) |
| WiFi/MCU | **Hi3861L** — always-on, holds WiFi + cloud keepalive, powers the T31 on/off |
| Flash | 8 MB NOR (Winbond **W25Q64**) — note: some sibling variants are 16 MB |
| Power | battery; the T31 (Linux) deep-sleeps, only the Hi3861L stays up |

Root access: flashed a patched firmware via a CH341A clip (base: **cg721-decloud**,
see credits) that fixes the stock `rcS` quote bug so `telnetd` comes up at boot.
After that: `telnet <cam> 23`, root, no password. Two camera-side hooks run our
code: `/config/custom.sh` (boot) and `/config/app.sh` (motion wake).

**Battery behaviour (important):** waking from deep sleep is a *cold reboot*; deep
sleep kills every non-`ubia` process. The T31 is only up (and `telnetd` reachable)
while something keeps it awake — in practice an **open live view**. A motion wake
is brief and only pushes a recorded clip; it does **not** start a live A/V stream.

---

## 2. The cloud stack: UBIC / TUTK / p4p

The Android app (`UBox`) streams over a **TUTK-based P2P SDK, rebranded "UBIC"/"p4p"**
(`libUBICAPIs.so`, `libUBIENotify.so`, `libWiFiDirectConfig.so`). The device side is
statically linked into `/system/ubia_t31` (4.7 MB; no separate `.so`).

Crucially there is a full **LAN-direct path** (no cloud needed once on the same LAN):
`p4p_client_send_lansearchreq`/`_handle_lansearchreq`, `p4p_client_send_lanstreamreq`,
`p4p_*_lanwakeupreq`, `p4p_device_auth`, a `knock` handshake, and `PUNCH2LAN` (switches
to local transport when phone and camera share a LAN). Cloud portals (for firewalling):
`portal.ubianet.com`, `portal.us.ubianet.com`, `portal.cn.ubianet.com`.

We confirmed with a packet capture that, on the same LAN, **the A/V stream is local**
(camera ⟷ phone, ephemeral UDP ports) — the cloud is not in the media path.

---

## 3. Crypto — `p4p_crypto_decode`

The UDP payloads are **not** AES. Symbols `p4p_XOR`, `p4p_crypto_encode/decode`,
`p4p_crypto_init`, `g_P4PCrypto` gave it away, plus a statistical tell: XORing two
different same-length video packets yielded long runs of equal/zero bytes.

- There is a hardcoded ASCII key at VA `0x98fd` in `libUBICAPIs.so`:
  **`"I believe 1 ^ill win the battle!"`** (32 bytes) — a classic TUTK key-reuse
  weakness. The keystream is **session-static** (same SDK key every session).
- But **plain repeating XOR produces zero H.265 start codes.** The transform is a
  **16-byte block cipher**: inside each block it is **affine over GF(2)** — a fixed
  128×128 bit-matrix plus a constant 16-byte keystream `K` — and it is **block-position
  independent** (every 16-byte block decodes the same way). `K` is 16-periodic:
  `9240c4ca8e2dadcc40ca40628dcd2b8d`.
- The **tail** (final partial block, `r < 16` bytes) uses its own affine map per `r`
  (odd `r` = pure XOR with the raw key, even `r` = a mix).

### How we extracted it exactly
Static disassembly of the helper functions (`calc_block_*`) was unreliable (obfuscated /
red-herring PLT names). Instead we **emulated the real library with Unicorn**: map the
`libUBICAPIs.so` PT_LOAD segments, stub the imports, call `p4p_crypto_init()` then
`p4p_crypto_decode(cipher,len)` and read back plaintext. With the lib as an oracle we
probed the affine map (128 full-block basis columns + per-`r` tail columns) and froze it
into tables. Result: a dependency-free pure-Python `decode()` that is **byte-identical
to the library on 170/170 real packets**.

→ `addon/rbxs40_receiver/rbxdecode.py` + `decode_tables.pkl` (`decode()` needs no Unicorn).

---

## 4. Transport + sub-fragment framing (the hard part)

Each decrypted UDP payload:

```
offset 0  : 07 18 10 00            transport magic
offset 4  : <u32 len>
offset 8  : 0a 14 12 00            A/V channel  (control channel differs)
offset 12 : <u32>                  (varies per session)
offset 16 : <sub-fragment(s)>      one UDP packet carries 1..5 sub-fragments
```

### Sub-fragment header — **24 bytes**, then raw data
```
+0   magic   5 bytes   [4-byte SESSION id][1-byte type]   type 0x51 = A/V down, 0x52 = control up
+5   3 bytes
+8   idA/seq u32       groups fragments of one frame (≈constant within a frame)
+12  fnum    u32       GLOBAL fragment sequence (monotonic, +1 per fragment)
+16  u32 = 0
+20  size    u32       number of DATA bytes in this fragment
+24  data    <size bytes>   raw slice bytes
```

Hard-won gotchas (each one cost a day of green frames):

1. **The magic is session-specific.** Only the trailing byte is fixed (`0x51`/`0x52`);
   the first 4 bytes are a per-session id. Detect it at runtime: the 5 bytes at
   offset 16 ending in `0x51`.
2. **Data starts at `+24`, length = the `size` field — not `+28`.** An earlier model
   used a 28-byte header and chopped 4 data bytes off every fragment → permanent
   corruption below the first CTU row.
3. **There is no per-fragment "flag" field.** What looks like `flag=0x11`/`0x13` is
   just the *first data byte*: a frame's leading TUTK preamble happens to start with
   `0x11`, the last fragment's with `0x13`, and middle fragments start with random
   slice data. Don't key on it.
4. **One UDP packet can carry several sub-fragments** (up to 5). Scan for every magic
   occurrence in the packet, not just offset 16.
5. **Retransmits repeat `fnum`.** Dedup by `fnum` (first wins) and order by `fnum`.
6. **Reassembly:** concat each fragment's `data` in `fnum` order, then cut the stream
   at the first **VPS** access unit (`00 00 00 01 40 01`). The per-frame preamble sits
   before each frame's start codes and the H.265 decoder resyncs over it.

GOP: one IDR every ~37 frames; the camera emits **one slice per frame** (single CABAC
stream), so a single lost mid-frame byte desyncs the whole frame → green below. That is
why *complete* capture matters (next section).

→ `addon/rbxs40_receiver/rbxdecode.py` (`depacketize()`).

---

## 5. Passive capture — getting a *complete* keyframe

We sniff the LAN on the camera with an `AF_PACKET`/`SOCK_DGRAM` raw socket
(`camera/sniff.c`, built as a constructor `.so`, `LD_PRELOAD`ed onto any exec'd
`busybox` applet so it runs without touching `ubia_t31`).

The IDR keyframe is a **burst of ~70–220 sub-fragments**. The first attempts captured
only ~7 of ~222 and we wrongly concluded "single-slice H.265 makes passive capture
impossible". The real cause was the **kernel ring buffer dropping the burst**:

- `SO_RCVBUF` (MIPS `0x1002`) is silently clamped to `rmem_max`. Use
  **`SO_RCVBUFFORCE`** (MIPS `0x21`, needs root/CAP_NET_ADMIN) with ~8 MB.
- Read the drop counter to *prove* it: `getsockopt(s, SOL_PACKET=263, PACKET_STATISTICS=6)`
  returns `{tp_packets, tp_drops}`. With the forced buffer: **`tp_drops = 0`**, every
  idB present, every frame complete. (MIPS socket constants: `SOL_SOCKET=0xffff`,
  `SO_RCVTIMEO=0x1006`, `SO_RCVBUF=0x1002`, `SO_RCVBUFFORCE=0x21`.)

With a drop-free capture the pipeline (decode → depacketize → `ffmpeg` first IDR → JPEG)
produces a sharp full-resolution frame. This is the shipped "B-lite" path — **no p4p
client needed**, just a correct sniffer + the Python decoder.

→ `camera/sniff.c`, `addon/rbxs40_receiver/rbx_snapshot.py`.

---

## 6. The active p4p client (research) — for a real live stream

For a continuous stream (vs on-demand snapshot) the clean route is to drive the real
session so the SDK's **RDT reliable layer** ACKs chunks and the camera retransmits
lost ones automatically. We brought the vendor lib up under **qemu-arm + glibc** far
enough that `p4p_mgmt_init` returns 0 and spawns its workers. Full write-up and the
reconstructed API in [`../protocol/RBX_CLIENT_REPORT.md`](../protocol/RBX_CLIENT_REPORT.md).
Highlights:

- **Loading an Android `armeabi_v7a` (bionic) lib under glibc** took 3 patches: flip the
  soft-float ELF flag (safe — no float crosses the boundary), neuter the Android
  `VERSYM/VERNEED` version tags, and — the real fix — **box the pthread objects**:
  bionic `pthread_mutex_t` is 4 B vs glibc's 24 B, so the lib's `malloc(4)` + glibc
  `pthread_mutex_init` smashed the heap and the stack canary.
- **Call sequence (LAN-direct):** `mgmt_init` → `setnetmode` → `set_callback` (a 9-fn-ptr
  struct) → `start_lansearch(flag, count, interval_ms)` → `cb.lansearch(uid, ip, port)`
  → `start(uid)` → `startvideo` → `cb.video(buf, len)`.
- **LAN discovery packet** (captured from the running lib, egress dropped): 48 bytes,
  `"AIBU"` magic | len=40 | type `0x1001` | flag | count | interval | client port. This
  is what a pure-Python client would broadcast to find/announce to the camera.
- **ACK layer:** `p4p_rdt_recv_video_send_ack`, `p4p_rdt_parse_video_ack` — the lib ACKs
  by idB and the camera retransmits, which is exactly what passive sniffing can't do.

Because the crypto and framing are already solved in Python, a from-scratch Python client
only needs: lansearch broadcast → `cb.lansearch` → knock/auth/`lanstreamreq` → feed the
video UDP through `rbxdecode` → send ACKs. The lib disassembly is the wire-format spec.

---

## 7. Sharp snapshot on motion (the practical win)

A battery motion-cam's real job is "a clear picture when something happens" — and that
needs no wake trickery at all. **Motion already wakes the camera**, and on each wake the
firmware records a **full-resolution clip** (`DCIM/*/*.mp4`, 2304×1296 HEVC) and our
`app.sh` uploads it to the receiver. So the receiver just pulls the clip's **first
keyframe** (`ffmpeg -frames:v 1`, the clip opens on an IDR) → JPEG → MQTT, and
`camera.rbx_s40` is a sharp full frame on every motion. No cloud, no app, no p4p session,
no live sniffing. This is the shipped default; the on-demand live snapshot (section 5) is
the extra for "show me *now* while it's already awake".

→ `addon/rbxs40_receiver/clip_receiver.py` (`process_motion_clip`, topic `MOTION_TOPIC`).

## 8. Open problem: cloud-free *on-demand* wake (looks impractical)

Waking a *sleeping* camera from the LAN on demand is the one piece that doesn't yield.
The T31 (and `telnetd`, and the whole p4p stack — the only thing that answers LAN
discovery) is **powered down** while asleep; only the always-on Hi3861L MCU is up. The
evidence points to **cloud-mediated wake**, not LAN:

- Even sitting idle on the LAN the camera keeps a **live cloud keepalive** — a packet
  capture shows it continuously resolving `m7.ubia…` (ubianet portal) and a connectivity
  check. The app almost certainly wakes it by a **cloud push to the MCU**.
- A LAN `lansearch` broadcast to a **sleeping** camera gets **no reply** — consistent with
  "no LAN listener while the Linux side is off".
- `p4p_*_lanwakeupreq` exists in the SDK, but that only proves the *phone* can send a LAN
  wake; it does **not** prove *this* MCU firmware listens for one while asleep.

So a cloud-free on-demand wake would likely require replaying the MCU's wake path or
reflashing the MCU (Phase 3) — high effort, low confidence. Given section 7 covers the
real use case, we stopped here rather than chase it.

---

## Credits

Built on top of **[michelostojski/cg721-decloud](https://github.com/michelostojski/cg721-decloud)**
(same Ingenic/TUTK hardware family, `addx` variant) — the firmware patch approach, the
camera-side loader pattern, and `clipup`/`mqttpub`/`h264tee` scaffolding come from there.
This project adds the ubia-variant work: the p4p crypto crack, the sub-fragment
reassembly, the drop-free capture fix, the Home Assistant snapshot pipeline, and the
qemu-based p4p client research.
