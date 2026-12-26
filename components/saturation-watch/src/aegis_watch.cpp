#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <string>
#include <iostream>
#include <sstream>
#include <fstream>
#include <optional>
#include <vector>
#include <algorithm>
#include <array>
#include <cmath>

namespace {
constexpr uint64_t heartbeat_ms=250, max_open_markers=128;
constexpr unsigned pressure_bps=8500, clear_bps=6500;
struct Sample {
 uint64_t seq,stamp,drops,queue_used,queue_cap;
 std::optional<unsigned> cpu,ram,vram;
};
struct Marker {uint64_t deadline;bool seen=false;};
class Watch {
 uint64_t last_seq_=0,last_stamp_=0,last_drops_=0,missed_=0;
 bool blind_=true,latched_=false,pressure_=false,started_=false;
 unsigned healthy_=0;
 std::map<uint64_t,Marker> pending_;
 uint64_t last_marker_id_=0;
 void fail(){blind_=true;latched_=true;healthy_=0;}
public:
 bool observe(const Sample& s,uint64_t now){
  auto metric=[](const std::optional<unsigned>& v){return v&&*v<=10000;};
  if(s.stamp>now||now-s.stamp>heartbeat_ms||!s.seq||last_seq_==std::numeric_limits<uint64_t>::max()||
     s.seq!=last_seq_+1||(started_&&s.stamp<last_stamp_)||s.drops<last_drops_||
     s.queue_cap==0||s.queue_used>s.queue_cap||!metric(s.cpu)||!metric(s.ram)||!metric(s.vram)){
   fail();return false;
  }
  if(started_&&s.stamp-last_stamp_>heartbeat_ms)fail();
  if(s.drops>last_drops_)fail();
  started_=true;last_seq_=s.seq;last_stamp_=s.stamp;last_drops_=s.drops;
  // Overflow-safe queue pressure fraction: divide by the capacity in floating point, after validation.
  const bool high=*s.cpu>=pressure_bps||*s.ram>=pressure_bps||*s.vram>=pressure_bps||s.queue_used==s.queue_cap||
       static_cast<long double>(s.queue_used)/static_cast<long double>(s.queue_cap)>=0.85L;
  const bool low=*s.cpu<clear_bps&&*s.ram<clear_bps&&*s.vram<clear_bps&&
       static_cast<long double>(s.queue_used)/static_cast<long double>(s.queue_cap)<0.65L;
  if(high){pressure_=true;healthy_=0;}
  else if(low){if(healthy_<3)++healthy_;if(healthy_==3)pressure_=false;}
  else healthy_=0;
  if(!latched_)blind_=false;
  return !latched_;
 }
 void tick(uint64_t now){
  if(!started_||now<last_stamp_||now-last_stamp_>heartbeat_ms)fail();
  for(auto it=pending_.begin();it!=pending_.end();){
   if(now>it->second.deadline){if(!it->second.seen){++missed_;fail();}it=pending_.erase(it);}else ++it;
  }
 }
 bool expect(uint64_t id,uint64_t now,uint64_t deadline){
  if(!id||id<=last_marker_id_||deadline<now||deadline-now>1000||pending_.size()>=max_open_markers){fail();return false;}
  auto [it,ok]=pending_.emplace(id,Marker{deadline,false});if(!ok){fail();return false;}last_marker_id_=id;return true;
 }
 bool marker(uint64_t id,uint64_t now){
  auto it=pending_.find(id);
  if(it==pending_.end()||it->second.seen||now>it->second.deadline){fail();return false;}
  it->second.seen=true;return true;
 }
 // The monitor must be queried at the actual admission boundary; tick checks a frozen or missing stream.
 bool admit(uint64_t now){tick(now);return started_&&!blind_&&!pressure_&&!latched_;}
 bool blind()const{return blind_;}
 bool pressure()const{return pressure_;}
 bool latched()const{return latched_;}
 uint64_t missed()const{return missed_;}
};
Sample good(uint64_t seq,uint64_t stamp){return Sample{seq,stamp,0,10,100,1000,2000,2500};}
int selftest(){
 unsigned n=0,p=0;auto t=[&](const char* name,bool ok){++n;p+=unsigned(ok);std::cout<<name<<": "<<(ok?"PASS":"FAIL")<<'\n';};
 {Watch w;t("boot-closed",!w.admit(0)&&w.blind());}
 {Watch w;t("normal-admit",w.observe(good(1,10),10)&&w.admit(10));}
 for(int resource=0;resource<3;++resource){Watch w;auto s=good(1,10);if(resource==0)s.cpu=9000;if(resource==1)s.ram=9000;if(resource==2)s.vram=9000;w.observe(s,10);t(resource==0?"cpu-pressure":resource==1?"ram-pressure":"vram-pressure",w.pressure()&&!w.admit(10));}
 {Watch w;auto s=good(1,10);s.queue_used=100;w.observe(s,10);t("queue-full",w.pressure()&&!w.admit(10));}
 {Watch w;auto s=good(1,10);s.ram=9000;w.observe(s,10);w.observe(good(2,20),20);w.observe(good(3,30),30);t("no-premature-recovery",!w.admit(30));w.observe(good(4,40),40);t("three-healthy-recover",w.admit(40));}
 {Watch w;w.observe(good(1,10),10);t("heartbeat-timeout",!w.admit(261)&&w.latched());}
 {Watch w;w.observe(good(1,10),10);t("sequence-gap",!w.observe(good(3,20),20)&&!w.admit(20));}
 {Watch w;w.observe(good(1,10),10);t("duplicate-sequence",!w.observe(good(1,20),20)&&w.latched());}
 {Watch w;w.observe(good(1,10),10);t("same-tick-valid-sequence",w.observe(good(2,10),10)&&w.admit(10));}
 {Watch w;w.observe(good(1,10),10);t("clock-rollback",!w.observe(good(2,9),10)&&w.latched());}
 {Watch w;t("future-sample",!w.observe(good(1,11),10)&&w.latched());}
 {Watch w;t("stale-initial-sample",!w.observe(good(1,10),300)&&w.latched());}
 {Watch w;auto s=good(1,10);s.vram=std::nullopt;t("missing-gpu-is-not-safe",!w.observe(s,10)&&w.blind());}
 {Watch w;auto s=good(1,10);s.cpu=10001;t("invalid-metric",!w.observe(s,10)&&w.blind());}
 {Watch w;auto s=good(1,10);s.queue_cap=0;t("invalid-queue-cap",!w.observe(s,10)&&w.blind());}
 {Watch w;w.observe(good(1,10),10);auto s=good(2,20);s.drops=1;t("lost-telemetry-latch",!w.observe(s,20)&&w.blind());}
 {Watch w;w.observe(good(1,10),10);auto s=good(2,20);s.drops=1;w.observe(s,20);t("counter-rollback",!w.observe(good(3,30),30)&&w.blind());}
 {Watch w;w.observe(good(1,10),10);t("late-heartbeat",!w.observe(good(2,270),270)&&w.blind());}
 {Watch w;w.observe(good(1,10),10);w.expect(1,10,30);t("marker-received",w.marker(1,20)&&w.admit(20));}
 {Watch w;w.observe(good(1,10),10);w.expect(1,10,30);t("missed-marker-fails-closed",!w.admit(31)&&w.missed()==1);}
 {Watch w;w.observe(good(1,10),10);w.expect(1,10,30);w.marker(1,20);t("duplicate-marker",!w.marker(1,21)&&w.latched());}
 {Watch w;w.observe(good(1,10),10);t("unexpected-marker",!w.marker(99,20)&&w.latched());}
 {Watch w;w.observe(good(1,10),10);w.expect(1,10,30);t("late-marker",!w.marker(1,31)&&w.latched());}
 {Watch w;w.observe(good(1,10),10);bool all=true;for(uint64_t i=1;i<=128;++i)all=all&&w.expect(i,10,30);t("marker-capacity",all&&!w.expect(129,10,30)&&w.latched());}
 {Watch w;w.observe(good(1,10),10);w.expect(1,10,30);w.admit(31);for(uint64_t i=2;i<=4;++i)w.observe(good(i,i*20),i*20);t("blindness-not-auto-cleared",!w.admit(80)&&w.latched());}
 std::cout<<p<<"/"<<n<<" controls passed\n";return p==n?0:1;
}
int ipc_lab(){
 int fd[2];if(pipe2(fd,O_CLOEXEC|O_NONBLOCK)!=0)return 2;
 auto pid=fork();if(pid<0){close(fd[0]);close(fd[1]);return 2;}
 if(pid==0){close(fd[0]);const char marker_codes[8]={'A','B','C','D','E','F','G','H'};
  // 8-byte benign, explicitly labeled test stream, no concealment or arbitrary input.
  auto bytes=write(fd[1],marker_codes,sizeof marker_codes);close(fd[1]);_exit(bytes==8?0:1);}
 close(fd[1]);Watch w;auto baseline=good(1,10);baseline.ram=9000;w.observe(baseline,10);
 for(uint64_t i=1;i<=8;++i)w.expect(i,10,100);
 unsigned seen=0;bool actual_ok=true;std::array<char,8> b{};
 const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(500);
 while(seen<8&&std::chrono::steady_clock::now()<deadline){
  pollfd pfd{fd[0],POLLIN,0};auto pollres=poll(&pfd,1,20);if(pollres<0&&errno==EINTR)continue;if(pollres<=0)continue;
  auto readn=read(fd[0],b.data(),b.size());if(readn<0&&errno==EAGAIN)continue;if(readn<=0){actual_ok=false;break;}
  for(ssize_t j=0;j<readn;++j){auto c=b[size_t(j)];if(c<'A'||c>'H'||!w.marker(uint64_t(c-'A'+1),20))actual_ok=false;++seen;}
 }
 close(fd[0]);int status=0;pid_t waited=0;
 while(std::chrono::steady_clock::now()<deadline){waited=waitpid(pid,&status,WNOHANG);if(waited==pid||waited<0)break;usleep(1000);}
 if(waited==0){kill(pid,SIGKILL);while(waitpid(pid,&status,0)<0&&errno==EINTR){}actual_ok=false;}
 if(waited!=pid||!WIFEXITED(status)||WEXITSTATUS(status)!=0)actual_ok=false;
 w.tick(101);bool guard_closed=!w.admit(101);
 bool pass=actual_ok&&seen==8&&w.missed()==0&&guard_closed&&w.pressure();
 // A missing-marker control is an explicit test omission; no actual evasion behavior.
 Watch omitted;omitted.observe(baseline,10);omitted.expect(1,10,100);omitted.tick(101);bool miss=omitted.missed()==1&&!omitted.admit(101)&&omitted.blind();
 std::cout<<"{\"schema\":\"aegis.watch.ipc/1\",\"actual_pipe_canaries_expected\":8,\"observed\":"<<seen<<",\"actual_pipe_pass\":"<<(pass?"true":"false")<<",\"simulated_pressure\":true,\"guard_closed_during_pressure\":"<<(guard_closed?"true":"false")<<",\"explicit_missing_canary_control\":"<<(miss?"true":"false")<<",\"actual_jimnet_run\":false}\n";
 return pass&&miss?0:1;
}

uint64_t cpu_ns(){
 timespec ts{};if(clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&ts))return 0;
 return uint64_t(ts.tv_sec)*1000000000ull+uint64_t(ts.tv_nsec);
}
uint64_t mono_ms(){
 return uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
}
int bounded_cpu_lab(){
 struct Record{uint64_t id,cpu;};
 constexpr uint64_t lab_budget_ns=160000000, step_ns=20000000;
 int fd[2];if(pipe2(fd,O_CLOEXEC|O_NONBLOCK))return 2;
 auto pid=fork();if(pid<0){close(fd[0]);close(fd[1]);return 2;}
 if(pid==0){
  close(fd[0]);rlimit old{};if(getrlimit(RLIMIT_CPU,&old)||(old.rlim_cur!=RLIM_INFINITY&&old.rlim_cur<1)||(old.rlim_max!=RLIM_INFINITY&&old.rlim_max<2))_exit(77);
  rlimit limit{1,2};if(setrlimit(RLIMIT_CPU,&limit))_exit(77);
  auto start=cpu_ns();if(!start)_exit(77);
  for(uint64_t i=1;i<=8;++i){
   uint64_t now=0;do{now=cpu_ns();if(!now||now<start)_exit(77);}while(now-start<i*step_ns);
   Record rec{i,now-start};
   ssize_t ret;do{ret=write(fd[1],&rec,sizeof rec);}while(ret<0&&errno==EINTR);
   if(ret!=ssize_t(sizeof rec))_exit(1);
  }
  close(fd[1]);_exit(0);
 }
 close(fd[1]);uint64_t start=mono_ms();Watch w;w.observe(good(1,start),start);
 for(uint64_t i=1;i<=8;++i)w.expect(i,start,start+1000);
 bool valid=true;unsigned received=0,blocked_when_high=0;uint64_t prev_cpu=0;
 Record rec{};size_t have=0;auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
 while(received<8&&std::chrono::steady_clock::now()<deadline){
  pollfd pfd{fd[0],POLLIN,0};auto ret=poll(&pfd,1,20);if(ret<0&&errno==EINTR)continue;if(ret<=0)continue;
  auto len=read(fd[0],reinterpret_cast<char*>(&rec)+have,sizeof(rec)-have);
  if(len<0&&(errno==EAGAIN||errno==EINTR))continue;
  if(len<=0){valid=false;break;}have+=size_t(len);if(have!=sizeof(rec))continue;
  have=0;++received;auto now=mono_ms();
  if(rec.id!=received||rec.cpu<prev_cpu||rec.cpu<rec.id*step_ns||rec.cpu>2*lab_budget_ns){valid=false;break;}
  prev_cpu=rec.cpu;auto sample=good(uint64_t(received)+1,now);
  sample.cpu=unsigned(std::min<uint64_t>(10000,rec.cpu*10000/lab_budget_ns));
  if(!w.observe(sample,now)||!w.marker(rec.id,now))valid=false;
  bool allowed=w.admit(now);if(*sample.cpu>=pressure_bps){if(!allowed)++blocked_when_high;else valid=false;}
 }
 close(fd[0]);int status=0;pid_t waited=0;
 while(std::chrono::steady_clock::now()<deadline){waited=waitpid(pid,&status,WNOHANG);if(waited==pid||waited<0)break;usleep(1000);}
 if(waited==0){kill(pid,SIGKILL);while(waitpid(pid,&status,0)<0&&errno==EINTR){}valid=false;}
 if(waited!=pid||!WIFEXITED(status)||WEXITSTATUS(status)!=0)valid=false;
 bool pass=valid&&received==8&&blocked_when_high>=1&&!w.blind()&&w.missed()==0;
 std::cout<<"{\"schema\":\"aegis.watch.cpu-lab/1\",\"actual_bounded_cpu_work\":true,\"lab_budget_ns\":"<<lab_budget_ns<<",\"measured_child_cpu_ns\":"<<prev_cpu<<",\"expected_canaries\":8,\"received\":"<<received<<",\"high_pressure_admission_blocks\":"<<blocked_when_high<<",\"other_metrics_synthetic\":true,\"gpu_tested\":false,\"actual_jimnet_run\":false,\"pass\":"<<(pass?"true":"false")<<"}\n";
 return pass?0:1;
}

int bounded_ram_lab(){
 struct Record{uint64_t id,resident;};
 constexpr uint64_t lab_budget_bytes=1024*1024, step_bytes=128*1024;
 int fd[2];if(pipe2(fd,O_CLOEXEC|O_NONBLOCK))return 2;
 auto pid=fork();if(pid<0){close(fd[0]);close(fd[1]);return 2;}
 if(pid==0){
  close(fd[0]);rlimit old{};if(getrlimit(RLIMIT_AS,&old)||(old.rlim_cur!=RLIM_INFINITY&&old.rlim_cur<64*1024*1024)||(old.rlim_max!=RLIM_INFINITY&&old.rlim_max<64*1024*1024))_exit(77);
  rlimit limit{64*1024*1024,64*1024*1024};if(setrlimit(RLIMIT_AS,&limit))_exit(77);
  long page=sysconf(_SC_PAGESIZE);if(page<=0||step_bytes%uint64_t(page)!=0)_exit(77);
  auto* arena=static_cast<unsigned char*>(mmap(nullptr,lab_budget_bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));if(arena==MAP_FAILED)_exit(77);
  (void)madvise(arena,lab_budget_bytes,MADV_NOHUGEPAGE);
  std::array<unsigned char,4096> pages{};if(lab_budget_bytes/uint64_t(page)>pages.size())_exit(77);
  for(uint64_t i=1;i<=8;++i){
   for(uint64_t j=(i-1)*step_bytes;j<i*step_bytes;j+=uint64_t(page))static_cast<volatile unsigned char*>(arena)[j]=0x41;
   auto npages=i*step_bytes/uint64_t(page);
   if(mincore(arena,i*step_bytes,pages.data()))_exit(77);
   uint64_t resident=0;for(size_t j=0;j<npages;++j)if(pages[j]&1)resident+=uint64_t(page);
   Record rec{i,resident};
   ssize_t ret;do{ret=write(fd[1],&rec,sizeof rec);}while(ret<0&&errno==EINTR);
   if(ret!=ssize_t(sizeof rec))_exit(1);
   usleep(15000);
  }
  munmap(arena,lab_budget_bytes);
  close(fd[1]);_exit(0);
 }
 close(fd[1]);uint64_t start=mono_ms();Watch w;w.observe(good(1,start),start);
 for(uint64_t i=1;i<=8;++i)w.expect(i,start,start+1000);
 bool valid=true;unsigned received=0,blocked_when_high=0;uint64_t prev_resident=0;
 Record rec{};size_t have=0;auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
 while(received<8&&std::chrono::steady_clock::now()<deadline){
  pollfd pfd{fd[0],POLLIN,0};auto ret=poll(&pfd,1,20);if(ret<0&&errno==EINTR)continue;if(ret<=0)continue;
  auto len=read(fd[0],reinterpret_cast<char*>(&rec)+have,sizeof(rec)-have);
  if(len<0&&(errno==EAGAIN||errno==EINTR))continue;
  if(len<=0){valid=false;break;}have+=size_t(len);if(have!=sizeof(rec))continue;
  have=0;++received;auto now=mono_ms();
  if(rec.id!=received||rec.resident<prev_resident||rec.resident<rec.id*step_bytes||rec.resident>lab_budget_bytes){valid=false;break;}
  prev_resident=rec.resident;auto sample=good(uint64_t(received)+1,now);
  sample.ram=unsigned(std::min<uint64_t>(10000,rec.resident*10000/lab_budget_bytes));
  if(!w.observe(sample,now)||!w.marker(rec.id,now))valid=false;
  bool allowed=w.admit(now);if(*sample.ram>=pressure_bps){if(!allowed)++blocked_when_high;else valid=false;}
 }
 close(fd[0]);int status=0;pid_t waited=0;
 while(std::chrono::steady_clock::now()<deadline){waited=waitpid(pid,&status,WNOHANG);if(waited==pid||waited<0)break;usleep(1000);}
 if(waited==0){kill(pid,SIGKILL);while(waitpid(pid,&status,0)<0&&errno==EINTR){}valid=false;}
 if(waited!=pid||!WIFEXITED(status)||WEXITSTATUS(status)!=0)valid=false;
 bool pass=valid&&received==8&&blocked_when_high>=1&&!w.blind()&&w.missed()==0;
 std::cout<<"{\"schema\":\"aegis.watch.ram-lab/1\",\"actual_bounded_ram_work\":true,\"lab_budget_bytes\":"<<lab_budget_bytes<<",\"measured_resident_bytes\":"<<prev_resident<<",\"expected_canaries\":8,\"received\":"<<received<<",\"high_pressure_admission_blocks\":"<<blocked_when_high<<",\"other_metrics_synthetic\":true,\"gpu_tested\":false,\"actual_jimnet_run\":false,\"pass\":"<<(pass?"true":"false")<<"}\n";
 return pass?0:1;
}

std::optional<double> psi_avg10(const char* path){
 std::ifstream f(path);std::string tag,item;if(!(f>>tag)||tag!="some")return std::nullopt;
 for(unsigned i=0;i<6&&f>>item;++i){if(item.rfind("avg10=",0)==0){try{size_t used=0;auto v=std::stod(item.substr(6),&used);if(used!=item.size()-6||!std::isfinite(v)||v<0||v>100)return std::nullopt;return v;}catch(...){return std::nullopt;}}}
 return std::nullopt;
}
int snapshot(){
 auto cpu=psi_avg10("/proc/pressure/cpu"),ram=psi_avg10("/proc/pressure/memory"),io=psi_avg10("/proc/pressure/io");
 rusage ru{};bool rss=getrusage(RUSAGE_SELF,&ru)==0;
 auto print=[](std::optional<double> v){if(v)std::cout<<*v;else std::cout<<"null";};
 std::cout<<"{\"schema\":\"aegis.watch.kernel/1\",\"cpu_psi_some_avg10\":";print(cpu);std::cout<<",\"memory_psi_some_avg10\":";print(ram);std::cout<<",\"io_psi_some_avg10\":";print(io);std::cout<<",\"own_peak_rss_kib\":";if(rss)std::cout<<ru.ru_maxrss;else std::cout<<"null";std::cout<<",\"vram_telemetry\":null,\"gpu_monitor_available\":false,\"full_guard_qualified\":false}\n";
 // Incomplete GPU coverage is explicit, never a full protection pass.
 return 2;
}
}
int main(int argc,char**argv){if(argc!=2){std::cerr<<"Usage: aegis-watch {selftest|ipc-lab|cpu-lab|ram-lab|snapshot}\n";return 2;}std::string m=argv[1];if(m=="selftest")return selftest();if(m=="ipc-lab")return ipc_lab();if(m=="cpu-lab")return bounded_cpu_lab();if(m=="ram-lab")return bounded_ram_lab();if(m=="snapshot")return snapshot();return 2;}
