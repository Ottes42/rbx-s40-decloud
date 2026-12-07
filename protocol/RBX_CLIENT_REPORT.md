# RBX-S40 p4p client (B-voll) — qemu bring-up + API reconstruction

Scope: run `libUBICAPIs.so` (Android armeabi_v7a, soft-float, bionic) under
qemu-arm + glibc far enough to characterise the p4p session API, and document
signatures + the LAN-direct call sequence. Crypto/depacketize already solved in
Python (`rbxdecode.py` + `decode_tables.pkl`) — NOT re-done here.

## (a) Does p4p_mgmt_init run under qemu? — **YES. It returns 0.**

```
[harness] dlopen OK; libbase=0x409bb000
[harness] calling p4p_mgmt_init(1,0,0,0,0,0)...
[...]p4p_crc32_table_init[1144] g_p4p_crc_table:0x429798 g_p4p_crc_buf:0x429798
[harness] p4p_mgmt_init returned 0 (0x0)
[ P4P_SDK_VERSION:03000219, build:Feb 28 2026,11:56:25] pAvChn:0x42aba8(allocsize:1480)
taosMemPoolInit, pool_p->pool=0x4151f008 blockSize:1400 numOfBlock=10240
```

`p4p_mgmt_init` initialises (crypto, crc, mem pool, AV channel pool via TDengine's
`taosMemPool`), **spawns its worker threads** (`p4p_main_task`, `p4p_netcheck_task`,
`p4p_localip_task` — the SDK-version line is printed by a worker after init
returns) and **returns 0**. SDK version **03000219, build Feb 28 2026**.

### What it took (reproducible)
The stock lib is refused by the only ARM glibc runtime here (hard-float). Three
load-time fixes + a shim that reconciles the bionic↔glibc ABI:

1. **Float-ABI flag** (`rbx_client_patchlib.py`): lib e_flags `0x05000200`
   (soft-float) → `0x05000400`. `ld-linux-armhf.so.3` (hard-float) otherwise
   rejects it with a misleading `ENOENT`. Safe: all 69 imports are
   integer/pointer — no float/double crosses the lib↔glibc boundary.
2. **Version tags** (`rbx_client_patchlib.py`): neuter `DT_VERSYM/VERNEED/
   VERNEEDNUM` → `DT_DEBUG`. The lib requires Android's `LIBC` version node,
   absent in glibc (`GLIBC_2.x`). Total ELF change: 13 bytes.
3. **pthread ABI reconciliation** (`rbx_client_shim.c`, LD_PRELOADed) — THE key
   fix. The lib uses **bionic struct sizes**: `pthread_mutex_t`=4B,
   `pthread_mutexattr_t`=4B, `pthread_attr_t`=24B; glibc's are 24/4/36.
   - `p4p_lock_create` does `malloc(4)` then `pthread_mutex_init` → glibc writes
     24B → heap smash (`malloc(): invalid size`). Also glibc's mutex code and the
     surrounding attr writes clobber the lib's **stack canary** (`__stack_chk_fail`).
   - `p4p_thread_create` puts a 24B `attr` at `sp+0x18` in a `0x38` frame with the
     canary at `sp+0x34`; glibc `pthread_attr_init` writes 36B past it → smash.
   - Shim fix: **box** a real glibc `pthread_mutex_t*` behind the lib's 4-byte
     handle (lazy-init on 0 for bionic static initialisers); keep `mutexattr`/`attr`
     writes ≤4B; interpose `pthread_create` to build a real glibc attr locally.

Shim also provides the 8 symbols glibc lacks (`__strlen_chk, __stack_chk_guard,
__errno, __android_log_print, __assert2, __FD_SET_chk, __FD_ISSET_chk,
__aeabi_memclr4`) and **drops+hexdumps network** (`sendto/send/connect`) so
nothing reaches the sleeping camera. Everything else (`__memcpy_chk, __memset_chk,
sockets, inet_*, __recvfrom_chk`, …) comes from glibc.

### Files (scratchpad, durable)
- `rbx_client_shim.c`      — the ABI shim (pthread box + 8 syms + net drop)
- `rbx_client_harness.c`   — dlopens lib, calls mgmt_init, prints fault PC on SIGSEGV
- `rbx_client_run.sh`      — qemu-arm invocation (LD_PRELOAD + LD_LIBRARY_PATH)
- `rbx_client_patchlib.py` — the 2 ELF patches (self-checked: 13 bytes)
- `libdir/`                — patched lib, shim, glibc soname symlinks
- `dis.py`                 — capstone helper used for all signatures
- `RBX_CLIENT_REPORT.md`   — this file
The on-disk `/share/rbxs40/libUBICAPIs.so` is **untouched** (original); the patched
copy lives only in `libdir/`.

## (b) Reconstructed signatures (from Thumb-2 disassembly)

Every exported p4p function checks two globals (g_mgmt, g_client) and returns
`0xFFFFFC18` (-1000, not init) / `0xFFFFFC16` (-1002, NULL arg).

```
int  p4p_mgmt_init(int a, uint16_t port, int c, int d, int e, uint16_t port2);
       // a validated to range 0..256 (likely max_sessions). port/port2 are 16-bit.
       // JNI wrapper Java_..._p4p_1mgmt_1init passes the Java jint/jshort through.
       // c,d,e exact meaning UNVERIFIED. (1,0,0,0,0,0) initialises successfully.
int  p4p_mgmt_exit(void);
int  p4p_mgmt_setnetmode(int mode);            // LAN-only vs P2P/relay
int  p4p_mgmt_getnetmode(void);
int  p4p_mgmt_runing(void);                     // (sic) running state

int  p4p_client_set_callback(void *cb);         // cb -> 36-byte struct = 9 fn ptrs,
       // memcpy'd into g_client+0xB4.
int  p4p_client_start(void *uid_or_ctx, int b); // arg0 checked != NULL
int  p4p_client_stop(...);
int  p4p_client_start_lansearch(uint8_t flag, int count, int interval_ms);
       // count<=0 -> default 10 ; interval_ms<=0 -> default 500
int  p4p_client_stop_lansearch(void);
int  p4p_client_startvideo(int chan, int b, int c, int d, int e);  // 5 args; arg1 signed
int  p4p_client_stopvideo(...);
int  p4p_client_send_ioctrl(...);  int p4p_client_send_avctrl(...);
int  p4p_client_randomID(...);
```

### Callback struct (register via p4p_client_set_callback)
Order is **inferred** from the GOT reference order of the Android bridges
(`.rel.plt` rel[26..32], the order the JNI layer wires them) — NOT read off the
dispatch sites (those index `g_client+0xB4` through a computed base I did not
fully trace). Arg counts are from the `ubic_java_cb_*` reference-impl prologues:

```
slot0 clientstatus(int,int)                          // 2 args (status, session idx)
slot1 loginstatus (int,int,int,int, s4,s5)           // 6 args
slot2 avctrl      (int,int,int,int)                   // ~4 args
slot3 ioctrl      (int,int,int,int, s4)               // 5 args
slot4 video       (int,int,int,int, void*buf,int len,s6,s7)  // 8 args;
                   //   buf (stack0) !=NULL, len (stack1) <=0x100000 (inferred frame cap)
slot5 audio       (int,int,int,int, s4,s5, ...)       // 6-7 args
slot6 lansearch   (char*uid,char*ip,int port,int,s4)  // 5 args; uid,ip !=NULL, port>=0
slot7,8  unknown  // 2 trailing slots; NOT confirmed to be NULL
```

## (c) Assumed LAN-direct call sequence
```
p4p_mgmt_init(...)                 // VERIFIED to return 0 under qemu
p4p_mgmt_setnetmode(LAN)           // optional: force LAN-direct
p4p_client_set_callback(&cb9)      // register the 9-ptr struct
p4p_client_start_lansearch(1,10,500)
   -> camera broadcast reply -> p4p_client_handle_lansearchrsp
   -> cb.lansearch(uid, ip, port)  // camera UID (inferred from null-checks/names)
p4p_client_start(uid, ...)         // LAN punch + login
   -> cb.loginstatus(...)
p4p_client_startvideo(chan, ...)
   -> frames via p4p_rdt_recv_video_input -> cb.video(buf,len,...)
```

**ACK/retransmit is built into the lib** (confirmed by symbol presence, not by a
live run): `p4p_rdt_recv_video_send_ack`, `p4p_rdt_parse_video_ack`,
`p4p_rdt_recv_video_tcarq/tcharq`, `p4p_client_send_packet`. So a live session
should ACK chunks and pull retransmits automatically → complete IDRs, which
passive sniffing cannot get (B-lite's blocker). This is the reason to drive the
real client. Also present: `ikcp_*` (KCP reliable UDP) and `taosMemPool*`.

## (d+) CAPTURED: the lansearch broadcast wire format (offline, egress dropped)
Calling `mgmt_init(1,0,0,0,0,0)` → `set_callback(cb9)` → `start_lansearch(1,2,500)`
emitted this 48-byte UDP broadcast (hexdumped by the shim, then dropped):
```
41494255 28000000 01100000 01000000 02000000 664468d0 f4010000 00000000 00000000 01000000 00000000 26ac0000
```
- `41494255`  = ASCII **"AIBU"** — p4p protocol magic
- `28000000`  = 0x28 = **40** = payload length (48 − 8-byte header)
- `01100000`  = type/cmd **0x1001** = lansearch request
- `01000000`  = flag = **1** (the `flag` arg)
- `02000000`  = **2** = the `count` arg I passed (confirms signature)
- `f4010000`  = 0x1F4 = **500** = the `interval_ms` arg I passed (confirms signature)
- `26ac0000`  = 0xAC26 = **44070** (a port, trailing)
This is the exact request a Python client would broadcast (dest UDP, typically
255.255.255.255:<cam port>). A worker thread SEGV'd afterwards (NULL callbacks +
another ABI spot in the receiver path) — does not affect the capture.

## (d) What lansearch returns
`p4p_client_start_lansearch(flag, retries=10, interval_ms=500)` broadcasts LAN
discovery; the reply is delivered to `cb.lansearch(char* uid, char* ip, int port,
...)` — the **UID string is the handle for `p4p_client_start`** (inferred from the
callback's non-null checks and `p4p_client_session_by_uid`). Cannot be observed
live: the camera is asleep and no lansearch exchange exists in `/share/rbxs40/`.

## (e) Blockers / next steps
1. **Live session is the only untested leg.** `mgmt_init` works offline; the
   actual discovery→login→video path can only be validated with the camera awake
   (and must then be allowed to touch it). The shim currently DROPS all egress.
2. **Exact `mgmt_init` args (c,d,e, port2)** unverified — `(1,0,…)` suffices for
   init but a real client may need real ports/flags. Trace the full JNI wrapper
   + the Java call site to pin them.
3. **Callback slot order / slots 7-8** inferred, not proven from dispatch sites.
   If it matters, single-step `p4p_client_video_callback` under qemu to read the
   exact `g_client+0xB4+4*k` index it calls.
4. **Auth model on LAN** unknown — likely UID-only (no cloud credential) for
   LAN-direct, but unconfirmed.

## Recommendation
Two now-de-risked paths to a live stream:
- **Drive the real lib under qemu** (init proven). Give it a real network (remove
  the shim's net-drop), call set_callback → start_lansearch → start → startvideo
  with the camera awake. The lib's RDT layer gives complete frames for free.
- **Pure-Python client** replicating the wire protocol: lansearch broadcast → UID
  → LAN punch/login → startvideo, then OUR `rbxdecode.decode`+`depacketize`, plus
  a Python ACK sender (phone→cam magic 0x52, flag 0x18, size 0, per idB). The
  disassembly of `p4p_client_send_lansearchreq / send_knock / send_lanstreamreq /
  rdt_recv_video_send_ack` is the spec; the shim's net-drop hexdump captures the
  exact outgoing bytes offline when you let `start_lansearch` run.
```
