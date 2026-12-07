/* sniff.so - LD_PRELOAD constructor UDP:32762 sniffer for Ingenic T31 (MIPS/uClibc).
 * AF_PACKET/SOCK_DGRAM on all ifaces, dumps packets touching port 32762 to a logfile.
 * Ignores SIGHUP so it survives the telnet window; self-stops after SNIFF_SECS.
 * Env: SNIFF_LOG (default /tmp/mnt/sdcard/sniff32762.log), SNIFF_SECS (default 45),
 *      SNIFF_PORT (default 32762). MIPS o32 constants explicit.
 */
typedef unsigned int u32; typedef unsigned short u16; typedef unsigned char u8;
typedef unsigned long size_t; typedef long ssize_t; typedef long time_t;

extern int socket(int,int,int);
extern int setsockopt(int,int,int,const void*,u32);
extern int getsockopt(int,int,int,void*,u32*);
extern ssize_t recvfrom(int,void*,size_t,int,void*,void*);
extern int open(const char*,int,int);
extern ssize_t write(int,const void*,size_t);
extern int close(int);
extern time_t time(time_t*);
extern char* getenv(const char*);
extern int atoi(const char*);
extern void* signal(int,void*);
extern int snprintf(char*,size_t,const char*,...);

#define AF_PACKET 17
#define SOCK_DGRAM 1            /* MIPS */
#define SOL_SOCKET 0xffff       /* MIPS */
#define SO_RCVTIMEO 0x1006      /* MIPS */
#define O_WRONLY 0x0001
#define O_CREAT  0x0100
#define O_APPEND 0x0008
#define SIGHUP 1
#define SIG_IGN ((void*)1)

struct timeval { long tv_sec; long tv_usec; };

static u16 htons_(u16 v){ return (u16)((v<<8)|(v>>8)); }

static void wln(int fd,const char*s){ int n=0; while(s[n])n++; write(fd,s,n); }
static const char HEX[]="0123456789abcdef";

static void dump(int fd,const u8*p,int len,u32 sip,u16 sp,u32 dip,u16 dp,int ulen)
{
    char b[128]; int n;
    n=snprintf(b,sizeof(b),"\n== %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u ulen=%d plen=%d ==\n",
        (sip>>24)&255,(sip>>16)&255,(sip>>8)&255,sip&255,sp,
        (dip>>24)&255,(dip>>16)&255,(dip>>8)&255,dip&255,dp,ulen,len);
    write(fd,b,n);
    int i,j; if(len>1600) len=1600;
    for(i=0;i<len;i+=16){
        char line[80]; int k=0;
        for(j=0;j<16;j++){ if(i+j<len){ u8 c=p[i+j]; line[k++]=HEX[c>>4]; line[k++]=HEX[c&15]; line[k++]=' '; } else { line[k++]=' ';line[k++]=' ';line[k++]=' '; } }
        line[k++]=' ';
        for(j=0;j<16 && i+j<len;j++){ u8 c=p[i+j]; line[k++]=(c>=32&&c<127)?c:'.'; }
        line[k++]='\n'; write(fd,line,k);
    }
}

static void wraw(int fd,const u8*pl,int len,u32 sip,u16 sp,u32 dip,u16 dp)
{
    u8 h[14];
    h[0]=len&0xff; h[1]=(len>>8)&0xff;
    h[2]=sip>>24;h[3]=sip>>16;h[4]=sip>>8;h[5]=sip;
    h[6]=sp>>8;h[7]=sp;
    h[8]=dip>>24;h[9]=dip>>16;h[10]=dip>>8;h[11]=dip;
    h[12]=dp>>8;h[13]=dp;
    write(fd,h,14); write(fd,pl,len);
}

__attribute__((constructor))
static void go(void)
{
    signal(SIGHUP, SIG_IGN);
    const char* logp=getenv("SNIFF_LOG"); if(!logp||!*logp) logp="/tmp/mnt/sdcard/sniff32762.log";
    const char* se=getenv("SNIFF_SECS"); int secs=(se&&*se)?atoi(se):45; if(secs<=0)secs=45;
    const char* pe=getenv("SNIFF_PORT"); int port=(pe&&*pe)?atoi(pe):32762;
    int fd=open(logp,O_WRONLY|O_CREAT|O_APPEND,0644);
    if(fd<0) return;
    int s=socket(AF_PACKET,SOCK_DGRAM,htons_(0x0003)); /* ETH_P_ALL */
    if(s<0){ wln(fd,"ERR: AF_PACKET socket failed (CONFIG_PACKET?)\n"); close(fd); return; }
    struct timeval tv; tv.tv_sec=1; tv.tv_usec=0;
    setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
    { int rb=8388608; if(setsockopt(s,SOL_SOCKET,0x21,&rb,sizeof(rb))<0) setsockopt(s,SOL_SOCKET,0x1002,&rb,sizeof(rb)); } /* 0x21=SO_RCVBUFFORCE (root, bypass rmem_max), fallback SO_RCVBUF */
    { char b[64]; int n=snprintf(b,sizeof(b),"START sniff port=%d secs=%d\n",port,secs); write(fd,b,n); }
    time_t start=time(0); int count=0,total=0;
    u8 buf[2048];
    while(time(0)-start < secs){
        ssize_t r=recvfrom(s,buf,sizeof(buf),0,0,0);
        if(r<28) continue;                      /* need IP(20)+UDP(8) min */
        if((buf[0]>>4)!=4) continue;            /* IPv4 */
        int ihl=(buf[0]&0x0f)*4; if(ihl<20) continue;
        if(buf[9]!=17) continue;                /* UDP */
        if(r < ihl+8) continue;
        u32 sip=(buf[12]<<24)|(buf[13]<<16)|(buf[14]<<8)|buf[15];
        u32 dip=(buf[16]<<24)|(buf[17]<<16)|(buf[18]<<8)|buf[19];
        const u8* udp=buf+ihl;
        u16 sp=(udp[0]<<8)|udp[1], dp=(udp[2]<<8)|udp[3];
        int ulen=(udp[4]<<8)|udp[5];
        total++;
        if(port!=0 && sp!=port && dp!=port) continue;
        const u8* pl=udp+8; int pllen=(int)r-(ihl+8);
        wraw(fd,pl,pllen,sip,sp,dip,dp);
        if(++count>=6000) break;
    }
    { unsigned st[2]={0,0}; u32 sl=sizeof(st); getsockopt(s,263,6,st,&sl);
      char b[96]; int n=snprintf(b,sizeof(b),"DONE count=%d total_udp=%d ring_pkts=%u ring_drops=%u\n",count,total,st[0],st[1]); write(fd,b,n); }
    close(s); close(fd);
}
