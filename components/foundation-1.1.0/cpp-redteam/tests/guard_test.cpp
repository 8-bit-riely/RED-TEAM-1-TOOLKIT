// Local negative test only. The guarded process tries non-egress operations
// which must be rejected by the kernel; there is no IP, destination, or send.
#include "../src/runtime_guard.hpp"
#include <iostream>
#include <string>
#if defined(__linux__)
#include <cerrno>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
int main() {
#if defined(__linux__)
    std::string error;
    if(!install_runtime_guard(error)) {std::cerr<<"FAIL guard setup: "<<error<<'\n';return 1;}
    int pass=0,fail=0;
    auto check=[&](bool ok,const char* label){std::cout<<(ok?"PASS ":"FAIL ")<<label<<'\n';if(ok)++pass;else ++fail;};
#ifdef __NR_socket
    errno=0;
    auto fd=::syscall(__NR_socket,AF_UNIX,SOCK_STREAM,0);
    auto saved=errno;
    if(fd>=0)::close(static_cast<int>(fd));
    check(fd==-1&&saved==EPERM,"AF_UNIX socket creation denied");
#endif
#ifdef __NR_socketpair
    int fds[2]{-1,-1};
    errno=0;
    auto rc=::syscall(__NR_socketpair,AF_UNIX,SOCK_STREAM,0,fds);
    auto pair_errno=errno;
    if(rc==0){::close(fds[0]);::close(fds[1]);}
    check(rc==-1&&pair_errno==EPERM,"AF_UNIX socketpair denied");
#endif
#ifdef __NR_execve
    char arg0[]="";
    char* const args[]={arg0,nullptr};
    char* const env[]={nullptr};
    errno=0;
    auto exec_rc=::syscall(__NR_execve,"",args,env);
    check(exec_rc==-1&&errno==EPERM,"execve denied for invalid empty path");
#endif
#ifdef __NR_io_uring_setup
    errno=0;
    auto uring_rc=::syscall(__NR_io_uring_setup,0,nullptr);
    if(uring_rc>=0)::close(static_cast<int>(uring_rc));
    check(uring_rc==-1&&errno==EPERM,"io_uring_setup denied");
#endif
    std::cout<<"Runtime guard negative tests: "<<pass<<" passed, "<<fail<<" failed\n";
    return fail||pass==0?1:0;
#else
    std::cout<<"SKIP: Linux kernel guard unavailable\n";return 0;
#endif
}
