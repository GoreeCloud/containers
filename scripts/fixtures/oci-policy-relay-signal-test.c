/* Inert first-party unit test: no OCI, sockets, namespaces or host workload. */
#define main relay_guest_main
#include "oci-policy-relay-guest.c"
#undef main
#include <sys/wait.h>
int main(void) {
 const int signals[]={SIGTERM,SIGALRM}, expected[]={0,40};
 for(int i=0;i<2;i++) {
  pid_t child=fork(); if(child<0)return 1;
  if(child==0) {
   if(install_handlers())_exit(99);
   if(raise(signals[i]))_exit(98);
   _exit(97);
  }
  int status;
  if(waitpid(child,&status,0)!=child||!WIFEXITED(status)||WEXITSTATUS(status)!=expected[i])return 2;
 }
 return 0;
}
