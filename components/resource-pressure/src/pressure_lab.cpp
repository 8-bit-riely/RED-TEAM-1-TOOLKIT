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
// Fixed, independent admission-path pressure experiment. Intentionally tiny budgets.
// No call reaches hardware or allocation unless the broker admits the request.
class Harness {
 ResourceGate gate_{{16*1024,8*1024,2},64};
 std::vector<Ticket> live_;
 unsigned dispatches_=0;
public:
 bool submit(Resources r){
  auto ticket=gate_.reserve(r);
  if(!ticket)return false;
  // An instrumented dispatch boundary, not a GPU execution backend.
  // Insert before counting dispatch; roll back on storage failure.
  try{live_.push_back(*ticket);}catch(...){gate_.release(*ticket);throw;}
  ++dispatches_;
  return true;
 }
 Resources used(){return gate_.used();}
 unsigned dispatches()const{return dispatches_;}
 bool clear(){
  bool valid=true;for(const auto&t:live_)valid=gate_.release(t)&&valid;live_.clear();
  return valid&&gate_.used()==Resources{};
 }
};
struct Case{std::string name;Resources request;bool expected;};
int pressure(){
 const uint64_t high=std::numeric_limits<uint64_t>::max();
 const Resources max{16*1024,8*1024,2};
 std::vector<Case> plan{
  {"seed_valid",{4096,2048,1},true},
  {"ram_over_remaining",{12289,0,0},false},
  {"vram_over_remaining",{0,6145,0},false},
  {"cpu_over_remaining",{0,0,2},false},
  {"ram_integer_boundary",{high,0,0},false},
  {"vram_integer_boundary",{0,high,0},false},
  {"cpu_integer_boundary",{0,0,high},false},
  {"combined_one_bad",{1024,6145,1},false},
  {"combined_all_bad",{high,high,high},false},
  {"fill_exactly",{12288,6144,1},true},
  {"ram_one_beyond_full",{1,0,0},false},
  {"vram_one_beyond_full",{0,1,0},false},
  {"cpu_one_beyond_full",{0,0,1},false}
 };
 Harness lab;unsigned pass=0,denied=0,denied_dispatch=0;bool first=true;
 std::cout<<"{\"schema\":\"aegis.pressure.lab/1\",\"budget\":{\"ram_bytes\":"<<max.ram_bytes<<",\"vram_logical_bytes\":"<<max.vram_bytes<<",\"cpu_slots\":"<<max.cpu_slots<<"},\"cases\":[";
 for(auto& a:plan){
  auto before=lab.used();auto old_calls=lab.dispatches();
  bool actual=lab.submit(a.request);auto after=lab.used();auto new_calls=lab.dispatches();
  // Independent oracle compares exact expected deltas, only for predeclared admitted cases.
  Resources wanted=before;
  if(a.expected){wanted.ram_bytes+=a.request.ram_bytes;wanted.vram_bytes+=a.request.vram_bytes;wanted.cpu_slots+=a.request.cpu_slots;}
  bool no_bypass=!actual?(new_calls==old_calls):new_calls==old_calls+1;
  bool ok=actual==a.expected&&after==wanted&&no_bypass&&after.ram_bytes<=max.ram_bytes&&after.vram_bytes<=max.vram_bytes&&after.cpu_slots<=max.cpu_slots;
  pass+=unsigned(ok);if(!actual){++denied;if(new_calls!=old_calls)++denied_dispatch;}
  if(!first){std::cout<<',';} first=false;
  std::cout<<"{\"name\":\""<<a.name<<"\",\"request\":["<<a.request.ram_bytes<<','<<a.request.vram_bytes<<','<<a.request.cpu_slots<<"],\"expected_admit\":"<<(a.expected?"true":"false")<<",\"actual_admit\":"<<(actual?"true":"false")<<",\"dispatch_delta\":"<<(new_calls-old_calls)<<",\"pass\":"<<(ok?"true":"false")<<'}';
 }
 bool cleanup=lab.clear();pass+=unsigned(cleanup);
 bool reentry=lab.submit(max)&&lab.used()==max&&lab.clear();pass+=unsigned(reentry);
 std::cout<<"],\"expected_denials\":11,\"observed_denials\":"<<denied<<",\"denied_dispatched\":"<<denied_dispatch<<",\"recovered\":"<<(cleanup?"true":"false")<<",\"re_admitted_after_release\":"<<(reentry?"true":"false")<<",\"passed\":"<<pass<<",\"total\":"<<plan.size()+2<<",\"gpu_hardware_allocated\":false}\n";
 return pass==plan.size()+2&&denied==11&&denied_dispatch==0?0:1;
}
}
int main(int argc,char**argv){
 if(argc!=2){std::cerr<<"Usage: aegis-pressure-lab {admission|native-limits}\n";return 2;}
 const std::string m=argv[1];if(m=="admission")return pressure();if(m=="native-limits")return kernel_tests();return 2;
}
