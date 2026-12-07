#!/usr/bin/env python3
"""RBX-S40 raw capture (wraw binary) -> clean full-frame JPEG.
Pipeline: parse wraw -> rbxdecode.decode (crypto) -> depacketize (H.265) ->
ffmpeg decode first IDR -> JPEG. Needs ffmpeg on PATH.
"""
import sys, os, struct, subprocess, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rbxdecode

CAM=(192,168,1,79)   # camera is always the sender of video

def parse_raw(path):
    """wraw: 'START..\\n' then records [2 len LE][sip4][sp2][dip4][dp2][payload], 'DONE..' trailer.
    Return decoded cam-originated UDP payloads (crypto-decoded)."""
    d=open(path,"rb").read()
    nl=d.find(b"\n"); start=nl+1 if 0<=nl<64 else 0
    done=d.find(b"DONE"); end=done if done>0 else len(d)
    out=[]; i=start
    while i+14<=end:
        ln=d[i]|(d[i+1]<<8)
        if ln==0 or ln>1600 or i+14+ln>end: break
        sip=tuple(d[i+2:i+6])
        if sip==CAM:
            out.append(rbxdecode.decode(d[i+14:i+14+ln]))
        i+=14+ln
    return out

def snapshot_jpeg(rawpath, outjpg, q=5):
    dec=parse_raw(rawpath)
    stream=rbxdecode.depacketize(dec)
    if not stream or stream[:5]!=b"\x00\x00\x00\x01\x40":
        raise RuntimeError("no VPS/keyframe in capture (%d bytes)"%len(stream))
    with tempfile.NamedTemporaryFile(suffix=".h265",delete=False) as f:
        f.write(stream); h=f.name
    try:
        r=subprocess.run(["ffmpeg","-v","error","-f","hevc","-i",h,
                          "-frames:v","1","-q:v",str(q),"-y",outjpg],
                         capture_output=True,text=True)
    finally:
        os.unlink(h)
    if not os.path.exists(outjpg) or os.path.getsize(outjpg)<4000:
        raise RuntimeError("ffmpeg produced no usable frame: "+r.stderr[:200])
    return os.path.getsize(outjpg)

if __name__=="__main__":
    raw,out=sys.argv[1],sys.argv[2]
    q=int(sys.argv[3]) if len(sys.argv)>3 else 5
    print("wrote",snapshot_jpeg(raw,out,q),"bytes to",out)
