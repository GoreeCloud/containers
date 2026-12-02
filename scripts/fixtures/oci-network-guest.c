#define _GNU_SOURCE
/* Fixed isolated TCP fixture, not an application server. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
static void expire(int n) { (void)n; _exit(40); }
static int listener(int port) {
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port),.sin_addr={.s_addr=htonl(INADDR_ANY)}};
    if(fd<0 || bind(fd,(struct sockaddr*)&a,sizeof a) || listen(fd,1)) return -1;
    return fd;
}
int main(void) {
    if(getpid()!=1 || getuid()!=0 || prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1 || prctl(PR_GET_SECCOMP,0,0,0,0)!=2) return 1;
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct c[2]={0};
    if(syscall(SYS_capget,&h,c))return 2;
    for(int i=0;i<2;i++)if(c[i].effective||c[i].permitted||c[i].inheritable)return 3;
    struct sigaction act={.sa_handler=expire};
    if(sigaction(SIGALRM,&act,0))return 4;
    alarm(25);
    int allow=listener(15432),deny=listener(15433);
    if(allow<0||deny<0)return 5;
#ifdef GC_HTTP_FIXTURE
    const char request[]="GET /ready HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n";
    const char *responses[]={
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 7\r\nConnection: close\r\n\r\nwaiting",
        "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nwrong!!",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nready"
    };
    for(int i=0;i<3;i++){
        int peer=accept4(allow,0,0,SOCK_CLOEXEC);
        if(peer<0)return 10;
        char buf[sizeof request-1];size_t n=0;
        while(n<sizeof buf){ssize_t got=read(peer,buf+n,sizeof buf-n);if(got<=0)return 11;n+=(size_t)got;}
        if(memcmp(buf,request,sizeof buf))return 12;
        const char *r=responses[i];size_t left=strlen(r);
        while(left){ssize_t sent=write(peer,r,left);if(sent<=0)return 13;r+=sent;left-=(size_t)sent;}
        close(peer);
    }
#else
    int peer=accept4(allow,0,0,SOCK_CLOEXEC);
    if(peer<0)return 6;
    const char msg[]="goreecloud-oci-net";
    char buf[sizeof msg];size_t n=0;
    while(n<sizeof buf){ssize_t got=read(peer,buf+n,sizeof buf-n);if(got<=0)return 7;n+=(size_t)got;}
    if(memcmp(msg,buf,sizeof msg)||write(peer,msg,sizeof msg)!=(ssize_t)sizeof msg)return 8;
    close(peer);
#endif
    close(deny);close(allow);
    return 0;
}
