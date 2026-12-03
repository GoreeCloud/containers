#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/capability.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>
/* PID 1 ignores default termination signals; install explicit finite exits. */
static void expire(int n) { (void)n; _exit(40); }
static void stop(int n) { (void)n; _exit(0); }
static int install_handlers(void) {
 struct sigaction a={.sa_handler=expire};
 if(sigemptyset(&a.sa_mask)||sigaction(SIGALRM,&a,0))return -1;
 a.sa_handler=stop;
 return sigaction(SIGTERM,&a,0);
}
static const unsigned char req[]={0,1,2,0xfe,0xff,0,5};
static const unsigned char resp[]={0xff,0x80,0,0x12,0x34};
static int exact(int fd,const unsigned char *s,size_t n){
 unsigned char b[64];size_t off=0;
 while(off<n){ssize_t r=read(fd,b+off,n-off);if(r<=0)return -1;off+=(size_t)r;}
 return memcmp(b,s,n)||read(fd,b,1)!=0;
}
static int query(const char *name,int code,struct in_addr *answer){
 unsigned char b[512]={0x23,0x45,1,0,0,1,0,0,0,0,0,0};size_t n=12;
 const char *p=name;while(*p){const char *end=strchr(p,'.');size_t z=end?(size_t)(end-p):strlen(p);if(z==0||z>63)return -1;b[n++]=(unsigned char)z;memcpy(b+n,p,z);n+=z;if(!end)break;p=end+1;}
 b[n++]=0;b[n++]=0;b[n++]=1;b[n++]=0;b[n++]=1;
 struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(1053),.sin_addr={.s_addr=htonl(INADDR_LOOPBACK)}};
 struct timeval tv={.tv_sec=0,.tv_usec=200000};
 for(int i=0;i<30;i++){
  int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);if(fd<0)return -2;
  if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv)||connect(fd,(struct sockaddr*)&a,sizeof a)||write(fd,b,n)!=(ssize_t)n){close(fd);return -3;}
  unsigned char r[513];ssize_t got=read(fd,r,sizeof r);close(fd);
  if(got<0){usleep(100000);continue;}
  if(got!=(ssize_t)(n+(code==0?16:0))||r[0]!=b[0]||r[1]!=b[1]||!(r[2]&0x80)||(r[3]&15)!=code||r[6]!=0||r[7]!=(code==0?1:0)||memcmp(b+12,r+12,n-12))return -4;
  if(code==0){if(r[n]!=0xc0||r[n+1]!=12||r[n+12]!=127||r[n+13]!=77||r[n+14]!=0||r[n+15]==0||r[n+15]>32)return -5;memcpy(answer,r+n+12,4);}
  return 0;
 }
 return -6;
}
int main(int argc,char **argv){
 if(argc!=2||getpid()!=1||getuid()!=0||prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1||prctl(PR_GET_SECCOMP,0,0,0,0)!=2)return 1;
 struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};struct __user_cap_data_struct c[2]={0};
 if(syscall(SYS_capget,&h,c))return 2;
 for(int i=0;i<2;i++)if(c[i].effective||c[i].permitted||c[i].inheritable)return 3;
 if(install_handlers())return 19;
 alarm(30);
 struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(15435),.sin_addr={.s_addr=htonl(INADDR_LOOPBACK)}};
 int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);if(fd<0)return 4;
 if(!strcmp(argv[1],"server")){
  if(bind(fd,(struct sockaddr*)&a,sizeof a)||listen(fd,1))return 5;
  int p=accept4(fd,0,0,SOCK_CLOEXEC);if(p<0)return 6;
#ifdef GC_TWO_CONNECTIONS
  int q=accept4(fd,0,0,SOCK_CLOEXEC);if(q<0)return 14;
#endif

  if(exact(p,req,sizeof req)||write(p,resp,sizeof resp)!=(ssize_t)sizeof resp||shutdown(p,SHUT_WR))return 7;
  close(p);
#ifdef GC_TWO_CONNECTIONS
  if(exact(q,req,sizeof req)||write(q,resp,sizeof resp)!=(ssize_t)sizeof resp||shutdown(q,SHUT_WR))return 15;
  close(q);
#endif
 }else if(!strcmp(argv[1],"client")){
  struct in_addr ip;
  if(connect(fd,(struct sockaddr*)&a,sizeof a)==0||errno!=ECONNREFUSED)return 8;
  close(fd);
  if(query("server.gc.internal",0,&ip)||query("denied.gc.internal",3,&ip)||query("example.org",5,&ip))return 9;
  a.sin_addr=ip;
  int deny=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);if(deny<0)return 10;
  struct sockaddr_in wrong=a;wrong.sin_port=htons(15436);
  if(connect(deny,(struct sockaddr*)&wrong,sizeof wrong)==0||errno!=ECONNREFUSED)return 11;
  close(deny);
  fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
  if(fd<0||connect(fd,(struct sockaddr*)&a,sizeof a)||write(fd,req,sizeof req)!=(ssize_t)sizeof req||shutdown(fd,SHUT_WR))return 12;
#ifdef GC_TWO_CONNECTIONS
  int q=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
  if(q<0||connect(q,(struct sockaddr*)&a,sizeof a)||write(q,req,sizeof req)!=(ssize_t)sizeof req||shutdown(q,SHUT_WR))return 16;
#endif
  if(exact(fd,resp,sizeof resp))return 17;
#ifdef GC_TWO_CONNECTIONS
  if(exact(q,resp,sizeof resp))return 18;
  close(q);
#endif
 }else return 13;
 sleep(5);close(fd);return 0;
}
