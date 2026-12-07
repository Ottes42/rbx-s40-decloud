/* Loads libUBICAPIs.so, calls p4p_mgmt_init; prints fault PC (lib-relative) on SIGSEGV. */
#define _GNU_SOURCE
#include <stdio.h>
#include <dlfcn.h>
#include <unistd.h>
#include <signal.h>
#include <ucontext.h>
#include <link.h>
#include <string.h>
static unsigned long libbase=0;
static int findbase(struct dl_phdr_info*i,size_t s,void*d){ (void)s;(void)d;
  if(strstr(i->dlpi_name,"libUBICAPIs")){ libbase=i->dlpi_addr; } return 0; }
static void segv(int sig,siginfo_t*si,void*uc){
  ucontext_t*u=uc; unsigned long pc=u->uc_mcontext.arm_pc, lr=u->uc_mcontext.arm_lr;
  fprintf(stderr,"[harness] SIGSEGV at addr=%p pc=0x%lx (lib+0x%lx) lr=0x%lx (lib+0x%lx)\n",
    si->si_addr, pc, pc-libbase, lr, lr-libbase);
  _exit(11);
}
int main(void){
  void*h=dlopen("libdir/libUBICAPIs.so", RTLD_NOW|RTLD_GLOBAL);
  if(!h){ fprintf(stderr,"[harness] dlopen FAILED: %s\n", dlerror()); return 1; }
  dl_iterate_phdr(findbase,0);
  fprintf(stderr,"[harness] dlopen OK; libbase=0x%lx\n", libbase);
  struct sigaction sa={0}; sa.sa_sigaction=segv; sa.sa_flags=SA_SIGINFO; sigaction(SIGSEGV,&sa,0);
  typedef int(*f_t)(int,int,int,int,int,int);
  f_t f=(f_t)dlsym(h,"p4p_mgmt_init");
  fprintf(stderr,"[harness] calling p4p_mgmt_init(1,0,0,0,0,0)...\n");
  int r=f(1,0,0,0,0,0);
  fprintf(stderr,"[harness] p4p_mgmt_init returned %d (0x%x)\n", r,(unsigned)r);
  return 0;
}
