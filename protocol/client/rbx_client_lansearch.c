/* After mgmt_init, fire p4p_client_start_lansearch and let the shim hexdump the
   outgoing discovery broadcast (egress is dropped -> camera untouched). */
#define _GNU_SOURCE
#include <stdio.h>
#include <dlfcn.h>
#include <unistd.h>
int main(void){
  void*h=dlopen("libdir/libUBICAPIs.so", RTLD_NOW|RTLD_GLOBAL);
  if(!h){ fprintf(stderr,"dlopen: %s\n",dlerror()); return 1; }
  int (*mgmt_init)(int,int,int,int,int,int)=dlsym(h,"p4p_mgmt_init");
  int (*set_cb)(void*)=dlsym(h,"p4p_client_set_callback");
  int (*lansearch)(int,int,int)=dlsym(h,"p4p_client_start_lansearch");
  fprintf(stderr,"mgmt_init=%d\n", mgmt_init(1,0,0,0,0,0));
  void *cb[9]={0,0,0,0,0,0,0,0,0};
  if(set_cb){ fprintf(stderr,"set_callback=%d\n", set_cb(cb)); }
  if(lansearch){ fprintf(stderr,"start_lansearch=%d\n", lansearch(1,2,500)); }
  for(int i=0;i<30;i++) usleep(100000);   // 3s for the broadcast to fire
  fprintf(stderr,"done\n");
  return 0;
}
