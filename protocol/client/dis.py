import sys
from elftools.elf.elffile import ELFFile
from capstone import *
F="/share/rbxs40/libUBICAPIs.so"
f=ELFFile(open(F,"rb"))
ds=f.get_section_by_name(".dynsym")
sv={s.name:(s["st_value"],s["st_size"]) for s in ds.iter_symbols() if s.name}
segs=[(s['p_vaddr'],s['p_filesz'],s['p_offset']) for s in f.iter_segments() if s['p_type']=='PT_LOAD']
raw=open(F,"rb").read()
def getdata(a,n):
    for v,fs,off in segs:
        if v<=a<v+fs: return raw[off+(a-v):off+(a-v)+n]
    return b""
def dis(name,limit=40):
    addr,size=sv[name]; thumb=addr&1; a=addr&~1
    data=getdata(a,size or limit*4)
    md=Cs(CS_ARCH_ARM, CS_MODE_THUMB if thumb else CS_MODE_ARM); md.detail=False
    print("### %s @0x%x (size %d) ###"%(name,addr,size))
    for k,i in enumerate(md.disasm(data,a)):
        print("  %06x %-8s %s"%(i.address,i.mnemonic,i.op_str))
        if k>limit: break
for n in sys.argv[1:]: dis(n)
