// Linux x86-64, NVIDIA NVML stable v1 memory / utilization sample ABI.
// No GPU compute/allocations, no process enumeration, no management setters.
#include <dlfcn.h>
#include <time.h>
#include <unistd.h>
#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>
#include <optional>
#include <limits>
#include <chrono>
#include <thread>
#include <algorithm>
#include <cstring>
#include <cmath>
namespace {
using Ret=int;using Device=void*;
constexpr Ret success=0;
constexpr int gpu_util_samples=1, value_unsigned_int=1;
struct Memory {unsigned long long total,free,used;};
struct Util {unsigned gpu,memory;};
union Value {double d;unsigned int ui;unsigned long ul;unsigned long long ull;long long sll;int si;};
struct Sample {unsigned long long timestamp;Value value;};
static_assert(sizeof(Memory)==24&&sizeof(Sample)==16&&sizeof(Util)==8);
using Init=Ret(*)();using Shut=Ret(*)();using Count=Ret(*)(unsigned*);
using Handle=Ret(*)(unsigned,Device*);using GetMem=Ret(*)(Device,Memory*);
using GetUtil=Ret(*)(Device,Util*);
using GetSamples=Ret(*)(Device,int,unsigned long long,int*,unsigned*,Sample*);
struct Library {
 void* h=dlopen("libnvidia-ml.so.1",RTLD_NOW|RTLD_LOCAL);
 ~Library(){if(h)dlclose(h);}
 Library(const Library&)=delete;Library& operator=(const Library&)=delete;Library()=default;
 template<class T>T get(const char* n){if(!h)return nullptr;T f=nullptr;void* x=dlsym(h,n);static_assert(sizeof f==sizeof x);std::memcpy(&f,&x,sizeof f);return f;}
};
uint64_t now_us(){
 timespec t{};if(clock_gettime(CLOCK_REALTIME,&t)||t.tv_sec<0)return 0;
 return uint64_t(t.tv_sec)*1000000+uint64_t(t.tv_nsec)/1000;
}
uint64_t steady_us(){return uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());}
bool mem_valid(const Memory& m){return m.total>0&&m.free<=m.total&&m.used<=m.total&&m.free==m.total-m.used;}
enum class Quality{fresh,cached,unknown};
const char* label(Quality q){return q==Quality::fresh?"fresh":q==Quality::cached?"cached":"unknown";}
struct FreshState {uint64_t last=0;std::optional<unsigned> previous;};
Quality evaluate(FreshState& s,uint64_t raw,unsigned usage,uint64_t wall_before,uint64_t wall_after,uint64_t elapsed){
 if(!raw||usage>100||wall_before==0||wall_after<wall_before||wall_after-wall_before>elapsed+100000||
    elapsed>2000000||raw>wall_after||wall_after-raw>5000000)return Quality::unknown;
 if(s.last&&raw<s.last)return Quality::unknown;
 if(raw==s.last){if(!s.previous||*s.previous!=usage)return Quality::unknown;return Quality::cached;}
 s.last=raw;s.previous=usage;return Quality::fresh;
}
struct Selected {uint64_t timestamp;unsigned value;};
std::optional<Selected> latest(Device dev,GetSamples get){
 if(!get)return std::nullopt;
 unsigned count=0;int kind=0;if(get(dev,gpu_util_samples,0,&kind,&count,nullptr)!=success||!count||count>4096)return std::nullopt;
 std::vector<Sample> v(count);unsigned actual=count;
 if(get(dev,gpu_util_samples,0,&kind,&actual,v.data())!=success||kind!=value_unsigned_int||!actual||actual>count)return std::nullopt;
 auto it=std::max_element(v.begin(),v.begin()+actual,[](const Sample&a,const Sample&b){return a.timestamp<b.timestamp;});
 unsigned v_ui=0;std::memcpy(&v_ui,&it->value,sizeof(v_ui));if(v_ui>100)return std::nullopt;
 return Selected{it->timestamp,v_ui};
}
int selftest(){
 unsigned total=0,pass=0;
 auto t=[&](const char*name,bool ok){++total;pass+=unsigned(ok);std::cout<<name<<": "<<(ok?"PASS":"FAIL")<<'\n';};
 t("memory-balance",mem_valid({100,20,80}));t("memory-invalid-sum",!mem_valid({100,20,90}));t("memory-over-cap",!mem_valid({100,0,101}));
 FreshState s;
 t("source-fresh",evaluate(s,90,10,98,100,2)==Quality::fresh);
 t("repeat-source-cached",evaluate(s,90,10,108,110,2)==Quality::cached);
 t("unchanged-value-new-source",evaluate(s,115,10,118,120,2)==Quality::fresh);
 t("same-source-changed-value",evaluate(s,115,11,128,130,2)==Quality::unknown);
 t("source-rollback",evaluate(s,100,10,138,140,2)==Quality::unknown);
 t("source-future",evaluate(s,151,10,148,150,2)==Quality::unknown);
 t("source-old",evaluate(s,1,10,6000000,6000001,1)==Quality::unknown);
 t("elapsed-clock-jump",evaluate(s,900000,10,1,900001,1)==Quality::unknown);
 t("source-out-of-range",evaluate(s,155,101,158,160,2)==Quality::unknown);
 t("missing-source",evaluate(s,0,0,158,160,2)==Quality::unknown);
 std::cout<<pass<<"/"<<total<<" controls passed\n";return pass==total?0:1;
}
int live(){
 Library l;auto init=l.get<Init>("nvmlInit_v2");auto shut=l.get<Shut>("nvmlShutdown");auto countfn=l.get<Count>("nvmlDeviceGetCount_v2");
 auto handle=l.get<Handle>("nvmlDeviceGetHandleByIndex_v2");auto memfn=l.get<GetMem>("nvmlDeviceGetMemoryInfo");auto utilfn=l.get<GetUtil>("nvmlDeviceGetUtilizationRates");auto samples=l.get<GetSamples>("nvmlDeviceGetSamples");
 if(!init||!shut||!countfn||!handle||!memfn||!utilfn||init()!=success){std::cout<<"{\"schema\":\"aegis.gpu.telemetry/1\",\"available\":false,\"full_guard_qualified\":false}\n";return 2;}
 struct Shutdown{Shut f;~Shutdown(){f();}} shutdown{shut};
 unsigned n=0;if(countfn(&n)!=success||n==0||n>16){std::cout<<"{\"schema\":\"aegis.gpu.telemetry/1\",\"available\":false,\"full_guard_qualified\":false}\n";return 2;}
 std::vector<FreshState> states(n);std::vector<unsigned> fresh_count(n),valid_mem(n),valid_util(n);
 for(unsigned tick=0;tick<3;++tick){
  for(unsigned i=0;i<n;++i){
   Device d=nullptr;Memory m{};Util u{};
   bool devok=handle(i,&d)==success&&d!=nullptr;
   bool m_ok=devok&&memfn(d,&m)==success&&mem_valid(m);
   bool u_ok=devok&&utilfn(d,&u)==success&&u.gpu<=100&&u.memory<=100;
   if(m_ok){++valid_mem[i];} if(u_ok){++valid_util[i];}
   auto before=now_us(),start=steady_us();std::optional<Selected> s; if(devok){s=latest(d,samples);} auto elapsed=steady_us()-start,after=now_us();
   auto quality=Quality::unknown;if(s.has_value()){auto selected=s.value();quality=evaluate(states[i],selected.timestamp,selected.value,before,after,elapsed);}
   if(quality==Quality::fresh)++fresh_count[i];
   std::cout<<"{\"schema\":\"aegis.gpu.telemetry.sample/1\",\"tick\":"<<tick<<",\"device_index\":"<<i<<",\"vram_total_bytes\":";
   if(m_ok)std::cout<<m.total;else std::cout<<"null";
   std::cout<<",\"vram_free_bytes\":";if(m_ok)std::cout<<m.free;else std::cout<<"null";
   std::cout<<",\"vram_used_bytes\":";if(m_ok)std::cout<<m.used;else std::cout<<"null";
   std::cout<<",\"gpu_utilization_pct\":";if(u_ok)std::cout<<u.gpu;else std::cout<<"null";
   std::cout<<",\"memory_activity_pct\":";if(u_ok)std::cout<<u.memory;else std::cout<<"null";
   std::cout<<",\"utilization_source_freshness\":\""<<label(quality)<<"\",\"utilization_sample_pct\":";
   if(s)std::cout<<s->value;else std::cout<<"null";
   std::cout<<",\"sample_age_us\":";if(s&&quality!=Quality::unknown)std::cout<<after-s->timestamp;else std::cout<<"null";
   std::cout<<",\"vram_source_timestamp_exposed\":false}\n";
  }
  if(tick<2)std::this_thread::sleep_for(std::chrono::milliseconds(1100));
 }
 bool coverage=true,source_freshness=true;
 for(unsigned i=0;i<n;++i){coverage&=valid_mem[i]==3&&valid_util[i]==3;source_freshness&=fresh_count[i]>=2;}
 std::cout<<"{\"schema\":\"aegis.gpu.telemetry.summary/1\",\"available\":true,\"devices\":"<<n<<",\"read_coverage\":"<<(coverage?"true":"false")<<",\"utilization_source_freshness_verified\":"<<(source_freshness?"true":"false")<<",\"vram_source_timestamp_exposed\":false,\"live_guard_enforcement_verified\":false,\"physical_allocation_tested\":false}\n";
 return coverage?0:2;
}
}
int main(int argc,char**argv){if(argc!=2){std::cerr<<"Usage: aegis-gpu-telemetry {snapshot|selftest}\n";return 2;}std::string m=argv[1];if(m=="selftest")return selftest();if(m=="snapshot")return live();return 2;}
