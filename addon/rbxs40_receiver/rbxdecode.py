#!/usr/bin/env python3
# Pure-Python RBX-S40 p4p_crypto_decode (affine, verified byte-identical to lib).
# Plus TUTK sub-fragment depacketizer -> H.265 elementary stream.
import pickle, struct, os
_T=pickle.load(open(os.path.join(os.path.dirname(__file__),"decode_tables.pkl"),"rb"))
_K=_T["K"]; _COLS=_T["cols"]; _TAIL=_T["tail"]

def decode(cipher):
    out=bytearray(); n=len(cipher); off=0
    while off+16<=n:
        blk=cipher[off:off+16]; o=bytearray(_K)
        for bit in range(128):
            if blk[bit>>3]>>(bit&7)&1:
                c=_COLS[bit]
                for i in range(16): o[i]^=c[i]
        out+=o; off+=16
    if off<n:
        r=n-off; blk=cipher[off:]; cr,tc=_TAIL[r]; o=bytearray(cr)
        for bit in range(r*8):
            if blk[bit>>3]>>(bit&7)&1:
                c=tc[bit]
                for i in range(r): o[i]^=c[i]
        out+=o
    return bytes(out)

def _session_magic(decoded_pkts):
    """AV sub-fragment magic is session-specific: 5 bytes at off16, last byte 0x51
    (0x51=A/V down, 0x52=control up). First 4 bytes are a per-session id."""
    from collections import Counter
    c=Counter(p[16:21] for p in decoded_pkts if len(p)>=21 and p[20]==0x51)
    return c.most_common(1)[0][0] if c else None

def depacketize(decoded_pkts):
    """decoded_pkts: list of decrypted UDP payloads. Returns an H.265 elementary stream.

    Sub-fragment layout (header 24 bytes from the magic):
      magic(5) | 3B | idA/seq(4) | fnum(4) | zero(4) | size(4) | data(size)
    One UDP packet carries 1..5 sub-fragments. data is raw slice bytes (no per-frag
    header); the frame's leading TUTK preamble sits before the first VPS start code
    and is skipped by cutting the stream at the first VPS. fnum is the global
    fragment sequence; retransmits repeat it, so dedup (first wins) and order by it."""
    MAGIC=_session_magic(decoded_pkts)
    if MAGIC is None: return b""
    seen={}
    for p in decoded_pkts:
        if p[16:21]!=MAGIC: continue
        i=0
        while True:
            a=p.find(MAGIC,i)
            if a<0: break
            i=a+1
            if a+24>len(p): continue
            fnum=struct.unpack("<I",p[a+12:a+16])[0]
            size=struct.unpack("<I",p[a+20:a+24])[0]
            seen.setdefault(fnum,p[a+24:a+24+size])
    out=b"".join(seen[k] for k in sorted(seen))
    k=out.find(b"\x00\x00\x00\x01\x40\x01")   # first VPS access unit
    return out[k:] if k>=0 else out
