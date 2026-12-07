# Camera-side code (Ingenic T31Z, MIPS32r2, uClibc 0.9.33.2)

Constructor `.so`s, `LD_PRELOAD`ed onto any exec'd `busybox` applet so they run
without touching the stock `ubia_t31` process.

- **sniff.c** — AF_PACKET raw sniffer. Drop-free: `SO_RCVBUFFORCE` (8 MB) + reports
  `PACKET_STATISTICS` `tp_drops` in the `DONE` trailer. Env: `SNIFF_PORT` (0=all),
  `SNIFF_SECS`, `SNIFF_LOG`. Output format: `START…\n` then records
  `[2B len LE][sip4][sp2][dip4][dp2][payload]`, then `DONE …`.
- **clipup.c** — minimal HTTP/1.0 uploader (POST a file to the LAN receiver). Env:
  `UP_HOST UP_PORT UP_FILE UP_NAME`.
- **mqttpub.c** — minimal MQTT 3.1.1 publisher (thumbnail → broker).
- **h264tee.c** — LD_PRELOAD RTSP tee (cg721 approach; dead on the ubia variant, kept
  for reference — see RE notes §2).
- **app.sh** — motion-wake hook: push newest clip + thumbnail.

## Build
`build.sh` needs clang (MIPS target) + lld, and the **device's own** uClibc libraries
in `./camlib/` (pulled from `/lib` on the camera — not shipped here, so imports resolve
exactly against what the device exports):
`libuClibc-0.9.33.2.so libdl-0.9.33.2.so libpthread-0.9.33.2.so`.
