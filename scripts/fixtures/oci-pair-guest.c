#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/capability.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
static int exact(int fd,const char *s) {
 char b[128];size_t n=strlen(s),i=0;
 while(i<n){ssize_t r=read(fd,b+i,n-i);if(r<=0)return -1;i+=(size_t)r;}
 return memcmp(b,s,n);
}
static int sendstr(int fd,const char *s){return write(fd,s,strlen(s))!=(ssize_t)strlen(s);}
int main(int argc,char **argv){
 if(argc!=2||getpid()!=1||getuid()!=0||prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1||prctl(PR_GET_SECCOMP,0,0,0,0)!=2)return 1;
 struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};struct __user_cap_data_struct c[2]={0};
 if(syscall(SYS_capget,&h,c))return 2;
 for(int i=0;i<2;i++)if(c[i].effective||c[i].permitted||c[i].inheritable)return 3;
 alarm(30);
 int fd=-1;
 if(!strcmp(argv[1],"server")){
  fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
  struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(15432),.sin_addr={.s_addr=htonl(INADDR_LOOPBACK)}};
  if(fd<0||bind(fd,(struct sockaddr*)&a,sizeof a)||listen(fd,1))return 4;
  int p=accept4(fd,0,0,SOCK_CLOEXEC);if(p<0)return 5;
  if(exact(p,"goreecloud-private-peer-request")||sendstr(p,"goreecloud-private-peer-response")||exact(p,"goreecloud-private-peer-ack")||sendstr(p,"goreecloud-private-peer-confirmed"))return 6;
  close(p);
 }else if(!strcmp(argv[1],"client")){
  struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(15434),.sin_addr={.s_addr=htonl(INADDR_LOOPBACK)}};
  // No direct target port or host address is reachable.
  fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
  struct sockaddr_in denied=a;denied.sin_port=htons(15432);
  if(fd<0||connect(fd,(struct sockaddr*)&denied,sizeof denied)==0||errno!=ECONNREFUSED)return 7;
  close(fd);fd=-1;
  for(int i=0;i<100;i++){fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);if(fd<0)return 8;if(connect(fd,(struct sockaddr*)&a,sizeof a)==0)break;close(fd);fd=-1;usleep(100000);}
  if(fd<0||sendstr(fd,"goreecloud-private-peer-request")||exact(fd,"goreecloud-private-peer-response")||sendstr(fd,"goreecloud-private-peer-ack")||exact(fd,"goreecloud-private-peer-confirmed"))return 9;
 }else return 10;
 sleep(5);close(fd);return 0;
}
