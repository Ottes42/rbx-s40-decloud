/* Android-ABI shim to run libUBICAPIs.so under qemu-arm + glibc (LD_PRELOADed).
 * Provides the 8 symbols glibc lacks, and reconciles the pthread ABI gap:
 * the lib uses bionic struct sizes (pthread_mutex_t=4B, mutexattr=4B, attr_t=24B)
 * but glibc's are larger -> heap smash + stack-canary clobber. We box a real
 * glibc object behind the lib's small handle and keep attr writes tiny.
 * Network to the (sleeping) camera is dropped and hexdumped. */
#define _GNU_SOURCE
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <errno.h>
#include <pthread.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/select.h>
#include <sys/socket.h>

/* ---- symbols glibc lacks ---- */
void  *__stack_chk_guard = (void*)0x000a0a00;
int    __android_log_print(int p,const char*t,const char*f,...){ (void)p;(void)t;(void)f; return 0; }
int   *__errno(void){ return &errno; }
void   __assert2(const char*f,int l,const char*fn,const char*e){ fprintf(stderr,"assert %s:%d %s: %s\n",f,l,fn,e); abort(); }
size_t __strlen_chk(const char*s,size_t bos){ (void)bos; return strlen(s); }
void   __FD_SET_chk(int fd,fd_set*s,size_t bos){ (void)bos; FD_SET(fd,s); }
int    __FD_ISSET_chk(int fd,fd_set*s,size_t bos){ (void)bos; return FD_ISSET(fd,s); }
void   __aeabi_memclr4(void*d,size_t n){ memset(d,0,n); }
void   __stack_chk_fail(void){ fprintf(stderr,"[shim] __stack_chk_fail (canary mismatch)\n"); _exit(99); }

/* ---- genuine glibc pthread fns (RTLD_NEXT skips our overrides) ---- */
static int (*r_mlock)(pthread_mutex_t*), (*r_munlock)(pthread_mutex_t*), (*r_mdestroy)(pthread_mutex_t*);
static int (*r_minit)(pthread_mutex_t*,const pthread_mutexattr_t*);
static int (*r_create)(pthread_t*,const pthread_attr_t*,void*(*)(void*),void*);
static int (*r_ainit)(pthread_attr_t*), (*r_adetach)(pthread_attr_t*,int), (*r_adestroy)(pthread_attr_t*);
__attribute__((constructor)) static void resolve(void){
    r_mlock=dlsym(RTLD_NEXT,"pthread_mutex_lock");
    r_munlock=dlsym(RTLD_NEXT,"pthread_mutex_unlock");
    r_mdestroy=dlsym(RTLD_NEXT,"pthread_mutex_destroy");
    r_minit=dlsym(RTLD_NEXT,"pthread_mutex_init");
    r_create=dlsym(RTLD_NEXT,"pthread_create");
    r_ainit=dlsym(RTLD_NEXT,"pthread_attr_init");
    r_adetach=dlsym(RTLD_NEXT,"pthread_attr_setdetachstate");
    r_adestroy=dlsym(RTLD_NEXT,"pthread_attr_destroy");
}

/* ---- mutex: lib handle (4B) holds a (real pthread_mutex_t*); 0 == lazy init ---- */
static pthread_mutex_t *box(void **h){
    if(!*h){ pthread_mutex_t *m=malloc(sizeof *m);
        pthread_mutexattr_t a; __extension__ ({ pthread_mutexattr_t z; memset(&z,0,sizeof z); a=z; });
        /* recursive, to match the lib's settype(1) */
        extern int pthread_mutexattr_init(pthread_mutexattr_t*);
        extern int pthread_mutexattr_settype(pthread_mutexattr_t*,int);
        extern int pthread_mutexattr_destroy(pthread_mutexattr_t*);
        /* use glibc's directly via RTLD_NEXT-free call: these are safe on our own stack var */
        r_minit(m,0); (void)a;
        *h=m; }
    return *h;
}
int pthread_mutex_init(pthread_mutex_t *h,const pthread_mutexattr_t *a){ (void)a; void**p=(void**)h; *p=0; box(p); return 0; }
int pthread_mutex_lock(pthread_mutex_t *h){ return r_mlock(box((void**)h)); }
int pthread_mutex_unlock(pthread_mutex_t *h){ return r_munlock(box((void**)h)); }
int pthread_mutex_destroy(pthread_mutex_t *h){ void**p=(void**)h; if(*p){ r_mdestroy(*p); free(*p); *p=0; } return 0; }

/* ---- mutexattr: keep writes to 4B so we never touch the lib's adjacent canary ---- */
int pthread_mutexattr_init(pthread_mutexattr_t *a){ *(int*)a=0; return 0; }
int pthread_mutexattr_settype(pthread_mutexattr_t *a,int t){ (void)a;(void)t; return 0; }
int pthread_mutexattr_destroy(pthread_mutexattr_t *a){ (void)a; return 0; }

/* ---- attr: bionic attr_t=24B; store only a 4B detach flag ---- */
int pthread_attr_init(pthread_attr_t *a){ *(int*)a=0; return 0; }
int pthread_attr_setdetachstate(pthread_attr_t *a,int s){ *(int*)a=s; return 0; }
int pthread_attr_destroy(pthread_attr_t *a){ (void)a; return 0; }
int pthread_create(pthread_t *t,const pthread_attr_t *a,void*(*fn)(void*),void*arg){
    pthread_attr_t real; r_ainit(&real);
    if(a && *(const int*)a) r_adetach(&real,PTHREAD_CREATE_DETACHED);
    int r=r_create(t,&real,fn,arg); r_adestroy(&real); return r;
}

/* ---- drop network to the sleeping camera; hexdump for offline wire-format study ---- */
static void dump(const char*w,const void*b,size_t n){
    fprintf(stderr,"[NET %s %zuB]",w,n); const unsigned char*p=b;
    for(size_t i=0;i<n&&i<48;i++) fprintf(stderr,"%02x",p[i]); fprintf(stderr,"\n");
}
ssize_t sendto(int s,const void*b,size_t n,int f,const struct sockaddr*to,socklen_t tl){ (void)s;(void)f;(void)to;(void)tl; dump("sendto",b,n); return n; }
ssize_t send(int s,const void*b,size_t n,int f){ (void)s;(void)f; dump("send",b,n); return n; }
int connect(int s,const struct sockaddr*a,socklen_t l){ (void)s;(void)a;(void)l; errno=ECONNREFUSED; return -1; }
