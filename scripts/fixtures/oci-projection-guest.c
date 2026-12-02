#define _GNU_SOURCE
/* Fixed synthetic read-only rootfs projection fixture. */
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>
static volatile sig_atomic_t stop;
static void on_term(int n){(void)n;stop=1;}
#ifndef GC_GUEST_ID
#define GC_GUEST_ID 0
#endif
int main(void){
    if(getpid()!=1||getuid()!=GC_GUEST_ID||geteuid()!=GC_GUEST_ID||getgid()!=GC_GUEST_ID||getegid()!=GC_GUEST_ID)return 1;
    if(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1||prctl(PR_GET_SECCOMP,0,0,0,0)!=2)return 2;
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct caps[2]={0};
    if(syscall(SYS_capget,&h,caps))return 3;
    for(int i=0;i<2;i++)if(caps[i].effective||caps[i].permitted||caps[i].inheritable)return 4;
    const char expected[]="reserved-synthetic-projection";
    char b[sizeof expected];
    int f=open("/data/payload",O_RDONLY|O_CLOEXEC);
    if(f<0||read(f,b,sizeof b)!=(ssize_t)(sizeof expected-1)||memcmp(b,expected,sizeof expected-1))return 5;
    close(f);
    struct statfs st;
    f=open("/data",O_RDONLY|O_DIRECTORY);
    if(f<0||fstatfs(f,&st)||!(st.f_flags&1))return 6;
    close(f);
    f=open("/data/payload",O_WRONLY|O_TRUNC);
    if(f>=0||(errno!=EROFS&&(GC_GUEST_ID==0||errno!=EACCES)))return 7;
    struct sigaction sa={0};sa.sa_handler=on_term;
    if(sigaction(SIGTERM,&sa,0))return 8;
    for(int i=0;i<300&&!stop;i++){struct timespec t={0,100000000L};nanosleep(&t,0);}
    return stop?0:9;
}
