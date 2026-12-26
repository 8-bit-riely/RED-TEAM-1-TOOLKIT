#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <charconv>
#include <array>
#include <cstring>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <algorithm>
#include <cerrno>
#include <poll.h>

namespace {
constexpr size_t limit_bytes=4*1024*1024, limit_rows=20000;
struct Fd {int fd=-1; explicit Fd(int x=-1):fd(x){} ~Fd(){if(fd>=0)close(fd);} Fd(const Fd&)=delete;Fd& operator=(const Fd&)=delete;};
std::string read_bounded(const char* path){
 Fd f(open(path,O_RDONLY|O_CLOEXEC));if(f.fd<0)throw std::runtime_error("kernel view unavailable");
 std::string result;std::array<char,4096> b{};
 for(;;){auto n=read(f.fd,b.data(),b.size());if(n<0&&errno==EINTR)continue;if(n<0)throw std::runtime_error("kernel view read error");if(n==0)break;if(result.size()+size_t(n)>limit_bytes)throw std::runtime_error("kernel view exceeds limit");result.append(b.data(),size_t(n));}
 return result;
}
template<class T>T number(const std::string& s,int base){
 T v{};auto [end,err]=std::from_chars(s.data(),s.data()+s.size(),v,base);
 if(err!=std::errc{}||end!=s.data()+s.size())throw std::runtime_error("invalid number");
 return v;
}
std::string scope(const std::string& a,bool v6) {
 if(a.size()!=(v6?32u:8u))throw std::runtime_error("address width");
 std::array<unsigned char,16> bytes{};
 for(size_t i=0;i<a.size()/8;++i){uint32_t w=number<uint32_t>(a.substr(i*8,8),16);std::memcpy(bytes.data()+i*4,&w,4);}
 auto end=bytes.begin()+(v6?16:4);
 if(std::all_of(bytes.begin(),end,[](unsigned char x){return x==0;}))return "wildcard";
 if(!v6)return bytes[0]==127?"loopback":"interface";
 bool prefix_zero=std::all_of(bytes.begin(),bytes.begin()+15,[](unsigned char x){return x==0;});
 if(prefix_zero&&bytes[15]==1)return "loopback";
 bool mapped=std::all_of(bytes.begin(),bytes.begin()+10,[](unsigned char x){return x==0;})&&bytes[10]==255&&bytes[11]==255;
 if(mapped&&bytes[12]==127)return "loopback-mapped";
 return "interface";
}
struct Entry{std::string proto,scope;uint16_t port;};
struct Table{std::vector<Entry> rows;size_t malformed=0;size_t inspected=0;};
Table parse_table(const std::string& data,const std::string& proto,bool ipv6,bool udp){
 std::istringstream stream(data);std::string line;Table out;
 if(!std::getline(stream,line)||line.find("local_address")==std::string::npos||(line.find("rem_address")==std::string::npos&&line.find("remote_address")==std::string::npos))throw std::runtime_error("missing kernel table header");
 while(std::getline(stream,line)){
  if(line.find_first_not_of(" \t\r")==std::string::npos)continue;
  if(++out.inspected>limit_rows)throw std::runtime_error("row limit");
  std::istringstream r(line);std::string slot,local,remote,state;
  if(!(r>>slot>>local>>remote>>state)){++out.malformed;continue;}
  try{
   if(slot.empty()||slot.back()!=':'||state.size()!=2)throw std::runtime_error("malformed row");
   (void)number<unsigned>(slot.substr(0,slot.size()-1),10);auto st=number<unsigned>(state,16);
   auto pos=local.find(':');auto rp=remote.find(':');
   if(pos==std::string::npos||rp==std::string::npos||local.size()-pos!=5||remote.size()-rp!=5)throw std::runtime_error("bad endpoint");
   auto addr=scope(local.substr(0,pos),ipv6);(void)scope(remote.substr(0,rp),ipv6);
   auto port=number<uint16_t>(local.substr(pos+1),16);auto rport=number<uint16_t>(remote.substr(rp+1),16);
   if(!port)continue;
   // TCP listen only. UDP unconnected, bound endpoints are distinct from TCP listeners.
   if((!udp&&st==0x0a)||(udp&&st==0x07&&rport==0))out.rows.push_back({proto,addr,port});
  }catch(...){++out.malformed;}
 }
 return out;
}
int surface(){
 struct Input{const char* path;const char* proto;bool v6,udp;};
 const Input inputs[]={{"/proc/net/tcp","tcp4",false,false},{"/proc/net/tcp6","tcp6",true,false},{"/proc/net/udp","udp4",false,true},{"/proc/net/udp6","udp6",true,true}};
 size_t exposed=0,malformed=0,failed=0,inspected=0;std::vector<Entry> all;
 std::cout<<"{\"schema\":\"aegis.linux.surface/1\",\"current_namespace_only\":true,\"tables\":[";
 bool first=true;
 for(auto& i:inputs){if(!first)std::cout<<',';first=false;std::cout<<"{\"protocol\":\""<<i.proto<<"\",";
  try{auto t=parse_table(read_bounded(i.path),i.proto,i.v6,i.udp);malformed+=t.malformed;inspected+=t.inspected;all.insert(all.end(),t.rows.begin(),t.rows.end());std::cout<<"\"read\":true,\"rows_inspected\":"<<t.inspected<<",\"malformed\":"<<t.malformed;}
  catch(...){++failed;std::cout<<"\"read\":false";}
  std::cout<<'}';
 }
 std::cout<<"],\"endpoints\":[";first=true;
 for(auto& e:all){bool candidate=e.scope=="wildcard"||e.scope=="interface";if(candidate)++exposed;if(!first)std::cout<<',';first=false;std::cout<<"{\"protocol\":\""<<e.proto<<"\",\"port\":"<<e.port<<",\"binding\":\""<<e.scope<<"\",\"review\":"<<(candidate?"true":"false")<<"}";}
 bool incomplete=failed||malformed;
 std::cout<<"],\"review_count\":"<<exposed<<",\"rows_inspected\":"<<inspected<<",\"incomplete\":"<<(incomplete?"true":"false")<<"}\n";
 return incomplete?2:(exposed?1:0);
}
struct Posture{uint64_t eff,prm,amb;unsigned nnp,seccomp;};
Posture parse_status(const std::string& text){
 std::istringstream in(text);std::map<std::string,std::string> wanted;
 for(std::string line;std::getline(in,line);){auto pos=line.find(':');if(pos==std::string::npos)continue;auto key=line.substr(0,pos);
  if(key!="CapEff"&&key!="CapPrm"&&key!="CapAmb"&&key!="NoNewPrivs"&&key!="Seccomp")continue;
  std::istringstream val(line.substr(pos+1));std::string token,extra;if(!(val>>token)||val>>extra||!wanted.emplace(key,token).second)throw std::runtime_error("invalid status field");
 }
 auto eff=number<uint64_t>(wanted.at("CapEff"),16),prm=number<uint64_t>(wanted.at("CapPrm"),16),amb=number<uint64_t>(wanted.at("CapAmb"),16);
 auto nnp=number<unsigned>(wanted.at("NoNewPrivs"),10),sc=number<unsigned>(wanted.at("Seccomp"),10);
 if(nnp>1||sc>2)throw std::runtime_error("invalid status value");
 return {eff,prm,amb,nnp,sc};
}
bool restricted(Posture p,uid_t uid){return uid!=0&&!p.eff&&!p.prm&&!p.amb&&p.nnp==1&&p.seccomp==2;}
int posture(){
 try{auto p=parse_status(read_bounded("/proc/self/status"));auto uid=geteuid();bool pass=restricted(p,uid);
 std::cout<<"{\"schema\":\"aegis.linux.posture/1\",\"euid_zero\":"<<(uid==0?"true":"false")<<",\"effective_caps_zero\":"<<(!p.eff?"true":"false")<<",\"permitted_caps_zero\":"<<(!p.prm?"true":"false")<<",\"ambient_caps_zero\":"<<(!p.amb?"true":"false")<<",\"no_new_privs\":"<<p.nnp<<",\"seccomp\":"<<p.seccomp<<",\"minimum_process_profile\":"<<(pass?"true":"false")<<",\"network_isolation_verified\":false}\n";return pass?0:1;}
 catch(...){std::cout<<"{\"schema\":\"aegis.linux.posture/1\",\"incomplete\":true}\n";return 2;}
}
bool peer_matches(int fd,uid_t uid,pid_t pid){
 struct ucred c{};socklen_t n=sizeof(c);
 return getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&c,&n)==0&&n==sizeof(c)&&c.uid==uid&&c.pid==pid;
}
int ipc(){
 int fds[2];if(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,fds)){std::cout<<"{\"schema\":\"aegis.linux.ipc/1\",\"executed\":false,\"reason\":\"socketpair_unavailable\"}\n";return 2;}
 Fd x(fds[0]),y(fds[1]);auto uid=geteuid();auto pid=getpid();
 bool real=peer_matches(x.fd,uid,pid);
 uid_t wrong=uid==0?1:0;
 bool wrong_uid=!peer_matches(x.fd,wrong,pid);
 bool wrong_pid=!peer_matches(x.fd,uid,pid==1?2:1);
 bool closed=!peer_matches(-1,uid,pid);
 // An untrusted claim cannot replace kernel identity. No user-supplied data or endpoints.
 bool claim_rejected=!peer_matches(y.fd,wrong,pid);
 unsigned pass=unsigned(real)+unsigned(wrong_uid)+unsigned(wrong_pid)+unsigned(closed)+unsigned(claim_rejected);
 std::cout<<"{\"schema\":\"aegis.linux.ipc/1\",\"executed\":true,\"cases\":5,\"passed\":"<<pass<<",\"actual_peer\":"<<(real?"true":"false")<<",\"wrong_uid_rejected\":"<<(wrong_uid?"true":"false")<<",\"wrong_pid_rejected\":"<<(wrong_pid?"true":"false")<<",\"closed_fd_rejected\":"<<(closed?"true":"false")<<",\"claimed_uid_rejected\":"<<(claim_rejected?"true":"false")<<",\"separate_os_user_tested\":false}\n";return pass==5?0:1;
}
std::string to_word(std::array<unsigned char,4> b){uint32_t v;std::memcpy(&v,b.data(),4);char buf[9];std::snprintf(buf,sizeof buf,"%08X",v);return buf;}
int tests(){
 unsigned total=0,pass=0;
 auto test=[&](const char* name,bool ok){++total;pass+=unsigned(ok);std::cout<<name<<": "<<(ok?"PASS":"FAIL")<<'\n';};
 auto loop=to_word({127,0,0,1}),other=to_word({10,0,0,2}),any=to_word({0,0,0,0});
 auto v6loop=any+any+any+to_word({0,0,0,1});
 auto mapped=any+any+to_word({0,0,255,255})+loop;
 test("ipv4-loopback",scope(loop,false)=="loopback");test("ipv4-wildcard",scope(any,false)=="wildcard");test("ipv4-interface",scope(other,false)=="interface");
 test("ipv6-loopback",scope(v6loop,true)=="loopback");test("ipv6-wildcard",scope(any+any+any+any,true)=="wildcard");test("ipv6-mapped-loopback",scope(mapped,true)=="loopback-mapped");
 const std::string h="sl local_address rem_address st\n";
 auto row=[&](std::string a,std::string s,std::string rp){return "0: "+a+":1F90 "+any+":"+rp+" "+s+"\n";};
 auto t=parse_table(h+row(loop,"0A","0000")+row(other,"01","4444")+row(any,"0A","0000"),"tcp4",false,false);
 test("tcp-state-filter",t.rows.size()==2&&t.malformed==0&&t.inspected==3);
 auto t6=parse_table("sl local_address remote_address st\n0: "+v6loop+":1F90 "+any+any+any+any+":0000 0A\n","tcp6",true,false);
 test("ipv6-kernel-header",t6.rows.size()==1&&t6.malformed==0&&t6.rows[0].scope=="loopback");
 test("port-decode",t.rows.size()==2&&t.rows[0].port==8080);
 auto u=parse_table(h+row(loop,"07","0000")+row(any,"01","1234"),"udp4",false,true);
 test("udp-unconnected-filter",u.rows.size()==1&&u.rows[0].scope=="loopback");
 auto m=parse_table(h+"0: XYZ:BBBB "+any+":0000 0A\n"+row(loop,"ZZ","0000")+row(loop,"0A","0000"),"tcp4",false,false);
 test("malformed-row-count",m.rows.size()==1&&m.malformed==2);
 try{(void)parse_table("not header\n","tcp4",false,false);test("header-fail-closed",false);}catch(...){test("header-fail-closed",true);}
 const std::string p="CapEff: 0000\nCapPrm: 0000\nCapAmb: 0000\nNoNewPrivs: 1\nSeccomp: 2\n";
 auto a=parse_status(p);test("restricted-profile",restricted(a,1000));test("uid-zero-reject",!restricted(a,0));
 auto b=a;b.eff=1;test("effective-capability-reject",!restricted(b,1000));
 b=a;b.prm=1;test("permitted-capability-reject",!restricted(b,1000));
 b=a;b.amb=1;test("ambient-capability-reject",!restricted(b,1000));
 b=a;b.nnp=0;test("privilege-escalation-profile-reject",!restricted(b,1000));
 b=a;b.seccomp=0;test("unfiltered-profile-reject",!restricted(b,1000));
 try{(void)parse_status(p+"CapEff: f\n");test("duplicate-status-rejected",false);}catch(...){test("duplicate-status-rejected",true);}
 try{(void)parse_status("Seccomp: 2\n");test("missing-status-rejected",false);}catch(...){test("missing-status-rejected",true);}
 std::cout<<pass<<"/"<<total<<" controls passed\n";return pass==total?0:1;
}
}
int main(int argc,char**argv){
 if(argc!=2){std::cerr<<"Usage: aegis-linux {surface|posture|ipc-selftest|selftest}\n";return 2;}
 std::string mode=argv[1];if(mode=="surface")return surface();if(mode=="posture")return posture();if(mode=="ipc-selftest")return ipc();if(mode=="selftest")return tests();return 2;
}
