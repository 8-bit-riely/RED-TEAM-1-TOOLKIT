#include "resource_gate.hpp"
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>
#include <chrono>
#include <thread>
#include <atomic>
#include <iostream>
#include <vector>
#include <array>
#include <limits>
#include <cerrno>
#include <string>

namespace {
using namespace aegis;
constexpr uint64_t MiB=1024ull*1024;
struct Result{bool executed;bool passed;std::string reason;};
int bounded_wait(pid_t child,int& status,int seconds){
 auto until=std::chrono::steady_clock::now()+std::chrono::seconds(seconds);
 while(std::chrono::steady_clock::now()<until){
  auto r=waitpid(child,&status,WNOHANG);if(r==child)return 0;if(r<0&&errno!=EINTR)return 2;
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
 }
 // Only terminate the child spawned by this test, no unrelated processes.
 kill(child,SIGKILL);while(waitpid(child,&status,0)<0&&errno==EINTR){}
 return 1;
}
Result ram_test(){
 // In a sacrificial child, set a conservative 64 MiB virtual-address limit.
 // Map attempt above the limit cannot allocate host memory; successful control is 1 page.
 auto child=fork();if(child<0)return {false,false,"fork_unavailable"};
 if(child==0){
  rlimit inherited{};if(getrlimit(RLIMIT_AS,&inherited)!=0)_exit(77);
  constexpr rlim_t cap=64*MiB;
  if((inherited.rlim_max!=RLIM_INFINITY&&inherited.rlim_max<cap)||(inherited.rlim_cur!=RLIM_INFINITY&&inherited.rlim_cur<cap))_exit(77);
  rlimit r{cap,cap};if(setrlimit(RLIMIT_AS,&r)!=0)_exit(77);
  void* ok=mmap(nullptr,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
  if(ok==MAP_FAILED)_exit(78);
  static_cast<volatile unsigned char*>(ok)[0]=0x41;munmap(ok,4096);
  errno=0;void* large=mmap(nullptr,65*MiB,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
  if(large!=MAP_FAILED){munmap(large,65*MiB);_exit(1);}
  _exit(errno==ENOMEM?0:79);
 }
 int status=0;auto w=bounded_wait(child,status,4);
 if(w)return {true,false,w==1?"wall_timeout":"wait_error"};
 if(WIFEXITED(status)&&WEXITSTATUS(status)==77)return {false,false,"limit_unavailable"};
 if(WIFEXITED(status)&&WEXITSTATUS(status)==78)return {false,false,"positive_control_unavailable"};
 return {true,WIFEXITED(status)&&WEXITSTATUS(status)==0,"one_page_positive_and_oversize_ENOMEM"};
}
Result cpu_test(){
 // One child; one CPU core, one second of CPU max before SIGXCPU, two seconds hard.
 auto child=fork();if(child<0)return {false,false,"fork_unavailable"};
 if(child==0){
  rlimit inherited{};if(getrlimit(RLIMIT_CPU,&inherited)!=0)_exit(77);
  if((inherited.rlim_max!=RLIM_INFINITY&&inherited.rlim_max<2)||(inherited.rlim_cur!=RLIM_INFINITY&&inherited.rlim_cur<1))_exit(77);
  struct sigaction action{};action.sa_handler=SIG_DFL;sigemptyset(&action.sa_mask);
  if(sigaction(SIGXCPU,&action,nullptr)!=0)_exit(77);
  sigset_t mask;sigemptyset(&mask);sigaddset(&mask,SIGXCPU);if(sigprocmask(SIG_UNBLOCK,&mask,nullptr)!=0)_exit(77);
  rlimit r{1,2};if(setrlimit(RLIMIT_CPU,&r)!=0)_exit(77);
  for(;;)std::atomic_signal_fence(std::memory_order_seq_cst);
 }
 int status=0;auto w=bounded_wait(child,status,5);
 if(w)return {true,false,w==1?"wall_timeout":"wait_error"};
 if(WIFEXITED(status)&&WEXITSTATUS(status)==77)return {false,false,"limit_unavailable"};
 return {true,WIFSIGNALED(status)&&WTERMSIG(status)==SIGXCPU,"expected_SIGXCPU"};
}
int kernel_tests(){
 auto r=ram_test(),c=cpu_test();auto out=[](const Result& x){std::cout<<"{\"executed\":"<<(x.executed?"true":"false")<<",\"passed\":"<<(x.passed?"true":"false")<<",\"reason\":\""<<x.reason<<"\"}";};
 std::cout<<"{\"schema\":\"aegis.linux.resource/1\",\"ram\":";out(r);std::cout<<",\"cpu\":";out(c);std::cout<<",\"gpu_allocation_tested\":false}\n";
 return !r.executed||!c.executed?2:(!(r.passed&&c.passed)?1:0);
}
int gates(){
 unsigned n=0,p=0;auto t=[&](const char* name,bool ok){++n;p+=unsigned(ok);std::cout<<name<<": "<<(ok?"PASS":"FAIL")<<'\n';};
 ResourceGate g({100,200,2});
 auto a=g.reserve({30,100,1});t("initial-admission",a.has_value());
 auto pre=g.used();t("over-ram-no-partial",!g.reserve({71,1,0})&&g.used()==pre);
 t("over-vram-no-partial",!g.reserve({1,101,0})&&g.used()==pre);
 t("over-cpu-no-partial",!g.reserve({1,1,2})&&g.used()==pre);
 auto b=g.reserve({70,100,1});t("exact-capacity",b.has_value()&&g.used()==Resources{100,200,2});
 t("reject-when-full",!g.reserve({1,0,0}));
 t("release-valid",a&&g.release(*a)&&g.used()==Resources{70,100,1});
 t("duplicate-token-rejected",a&&!g.release(*a));
 ResourceGate other({100,100,100});auto foreign=other.reserve({1,1,1});t("cross-gate-token-rejected",foreign&&!g.release(*foreign)&&g.used()==Resources{70,100,1});
 t("release-all",b&&g.release(*b)&&g.used()==Resources{});
 t("zero-request-rejected",!g.reserve({}));
 ResourceGate z({0,0,0});t("zero-budget-reject",!z.reserve({1,0,0}));
 auto max=std::numeric_limits<uint64_t>::max();ResourceGate big({max,max,max});
 auto huge=big.reserve({max-1,max-1,max-1});t("large-accounting",huge.has_value());
 t("unsigned-overflow-denied",!big.reserve({2,0,0})&&big.used()==Resources{max-1,max-1,max-1});
 auto last=big.reserve({1,1,1});t("uint64-boundary-exact",last.has_value()&&big.used()==Resources{max,max,max});
 t("free-vram-headroom",gpu_budget(100,20)==80&&gpu_budget(20,100)==0&&gpu_budget(20,20)==0);
 ResourceGate limited({100,100,100},1);auto one=limited.reserve({1,0,0});t("receipt-count-limit",one&&!limited.reserve({1,0,0}));
 ResourceGate race({8,8,8});std::atomic<unsigned> admitted{0};std::array<std::optional<Ticket>,16> grants{};
 std::vector<std::thread> workers;for(size_t i=0;i<grants.size();++i){workers.emplace_back([&,i]{grants[i]=race.reserve({1,1,1});if(grants[i])++admitted;});}
 for(auto& w:workers)w.join();
 t("concurrent-admission-cap",admitted==8&&race.used()==Resources{8,8,8});
 unsigned returned=0;for(auto& gnt:grants){if(gnt&&race.release(*gnt))++returned;}t("concurrent-ticket-recovery",returned==8&&race.used()==Resources{});
 std::cout<<p<<"/"<<n<<" controls passed\n";return p==n?0:1;
}
}
int main(int argc,char**argv){if(argc!=2){std::cerr<<"Usage: aegis-resource {selftest|kernel-selftest}\n";return 2;}std::string arg=argv[1];if(arg=="selftest")return gates();if(arg=="kernel-selftest")return kernel_tests();return 2;}
