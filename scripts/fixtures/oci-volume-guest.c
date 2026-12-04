#define _GNU_SOURCE
/* Synthetic fixture only. No arbitrary paths or network. */
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/statvfs.h>
#include <unistd.h>
#ifndef GC_VOLUME_UID
#define GC_VOLUME_UID 0
#endif
#ifndef GC_VOLUME_TARGET
#define GC_VOLUME_TARGET "/data"
#endif
int main(int argc,char **argv) {
    if(argc!=2 || getpid()!=1 || getuid()!=GC_VOLUME_UID || geteuid()!=GC_VOLUME_UID || getgid()!=GC_VOLUME_UID || getegid()!=GC_VOLUME_UID || prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1 || prctl(PR_GET_SECCOMP,0,0,0,0)!=2) return 1;
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct c[2]={0};
    if(syscall(SYS_capget,&h,c)) return 10;
    for(int i=0;i<2;i++) if(c[i].effective||c[i].permitted||c[i].inheritable) return 11;
    if(socket(AF_INET,SOCK_STREAM,0)>=0||errno!=EPERM) return 12;
    struct statvfs root;
    if(statvfs("/",&root)||!(root.f_flag&ST_RDONLY)) return 13;
    struct statvfs st;
    if(statvfs(GC_VOLUME_TARGET,&st)!=0 || !(st.f_flag&ST_NOSUID) || !(st.f_flag&ST_NODEV) || !(st.f_flag&ST_NOEXEC)) return 2;
    const char payload[]="goreecloud-oci-persistent-fixture";
    if(!strcmp(argv[1],"write")) {
        if(st.f_flag&ST_RDONLY) return 3;
        int f=open(GC_VOLUME_TARGET "/payload",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
        if(f<0 || write(f,payload,sizeof payload)!=(ssize_t)sizeof payload || fsync(f) || close(f)) return 4;
        int dir=open(GC_VOLUME_TARGET,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if(dir<0 || fsync(dir) || close(dir)) return 5;
    } else if(!strcmp(argv[1],"verify")) {
        if(!(st.f_flag&ST_RDONLY))return 6;
        char buf[sizeof payload];
        int f=open(GC_VOLUME_TARGET "/payload",O_RDONLY|O_CLOEXEC);
        if(f<0 || read(f,buf,sizeof buf)!=(ssize_t)sizeof buf || memcmp(buf,payload,sizeof buf) || close(f))return 7;
        f=open(GC_VOLUME_TARGET "/denied",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
        if(f>=0 || errno!=EROFS)return 8;
    } else return 9;
#ifdef GC_VOLUME_HOLD
    sleep(GC_VOLUME_HOLD);
#endif
    return 0;
}
