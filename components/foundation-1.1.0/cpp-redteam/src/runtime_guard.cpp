#include "runtime_guard.hpp"
#if defined(__linux__)
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <vector>
#endif

const char* runtime_guard_mode() {
#if defined(__linux__)
    return "linux-seccomp-network-process-deny";
#else
    return "non-linux-code-level-only";
#endif
}

bool install_runtime_guard(std::string& error) {
#if defined(__linux__)
#if defined(__x86_64__) && !defined(__ILP32__)
    constexpr std::uint32_t arch=AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    constexpr std::uint32_t arch=AUDIT_ARCH_AARCH64;
#elif defined(__i386__)
    constexpr std::uint32_t arch=AUDIT_ARCH_I386;
#else
    error="unsupported Linux architecture for seccomp filter";
    return false;
#endif
#if (defined(__x86_64__) && !defined(__ILP32__)) || defined(__aarch64__) || defined(__i386__)
    constexpr std::uint32_t denied=SECCOMP_RET_ERRNO|static_cast<std::uint32_t>(EPERM);
    std::vector<sock_filter> code;
    code.push_back(BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)));
    code.push_back(BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,arch,1,0));
    code.push_back(BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS));
    code.push_back(BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)));
#if defined(__x86_64__)
    // x32 shares the x86_64 audit tag but uses a separate syscall namespace.
    code.push_back(BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,0x40000000U,0,1));
    code.push_back(BPF_STMT(BPF_RET|BPF_K,denied));
#endif
    const auto block=[&](std::uint32_t nr){
        code.push_back(BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,nr,0,1));
        code.push_back(BPF_STMT(BPF_RET|BPF_K,denied));
    };
#ifdef __NR_socket
    block(__NR_socket);
#endif
#ifdef __NR_socketcall
    block(__NR_socketcall);
#endif
#ifdef __NR_socketpair
    block(__NR_socketpair);
#endif
#ifdef __NR_connect
    block(__NR_connect);
#endif
#ifdef __NR_bind
    block(__NR_bind);
#endif
#ifdef __NR_listen
    block(__NR_listen);
#endif
#ifdef __NR_accept
    block(__NR_accept);
#endif
#ifdef __NR_accept4
    block(__NR_accept4);
#endif
#ifdef __NR_sendto
    block(__NR_sendto);
#endif
#ifdef __NR_sendmsg
    block(__NR_sendmsg);
#endif
#ifdef __NR_sendmmsg
    block(__NR_sendmmsg);
#endif
#ifdef __NR_recvfrom
    block(__NR_recvfrom);
#endif
#ifdef __NR_recvmsg
    block(__NR_recvmsg);
#endif
#ifdef __NR_recvmmsg
    block(__NR_recvmmsg);
#endif
#ifdef __NR_io_uring_setup
    block(__NR_io_uring_setup);
#endif
#ifdef __NR_io_uring_enter
    block(__NR_io_uring_enter);
#endif
#ifdef __NR_io_uring_register
    block(__NR_io_uring_register);
#endif
#ifdef __NR_execve
    block(__NR_execve);
#endif
#ifdef __NR_execveat
    block(__NR_execveat);
#endif
#ifdef __NR_clone
    block(__NR_clone);
#endif
#ifdef __NR_clone3
    block(__NR_clone3);
#endif
#ifdef __NR_fork
    block(__NR_fork);
#endif
#ifdef __NR_vfork
    block(__NR_vfork);
#endif
#ifdef __NR_ptrace
    block(__NR_ptrace);
#endif
    code.push_back(BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW));
    struct sock_fprog program{static_cast<unsigned short>(code.size()),code.data()};
    if(::prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)!=0) {
        error="could not set no-new-privileges";
        return false;
    }
    if(::prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program)!=0) {
        error="could not install seccomp filter";
        return false;
    }
    if(::prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1||::prctl(PR_GET_SECCOMP,0,0,0,0)!=SECCOMP_MODE_FILTER) {
        error="kernel failed seccomp state verification";
        return false;
    }
    return true;
#endif
#else
    (void)error;
    return true;
#endif
}
