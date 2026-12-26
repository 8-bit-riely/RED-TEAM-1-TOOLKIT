#include "runtime_guard.hpp"
#include <sys/socket.h>
#include <sys/prctl.h>
#include <linux/seccomp.h>
#include <unistd.h>
#include <cerrno>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <map>
#include <algorithm>
bool zero_hex(const std::string& s){return !s.empty()&&std::all_of(s.begin(),s.end(),[](char c){return c=='0';});}
int main(int argc,char**argv){
 if(argc!=2||std::string(argv[1])!="--verify"){std::cerr<<"Usage: aegis-guarded-worker --verify\n";return 2;}
 std::string err;
 if(!install_runtime_guard(err)){std::cout<<"{\"schema\":\"aegis.worker.guard/1\",\"executed\":false,\"pass\":false}\n";return 2;}
 std::map<std::string,std::string> fields;std::ifstream f("/proc/self/status");
 for(std::string line;std::getline(f,line);){
  auto pos=line.find(':');if(pos==std::string::npos)continue;auto k=line.substr(0,pos);
  if(k!="CapEff"&&k!="CapPrm"&&k!="CapAmb")continue;
  std::istringstream in(line.substr(pos+1));std::string v;if(in>>v)fields.emplace(k,v);
 }
 const bool caps=fields.size()==3&&zero_hex(fields["CapEff"])&&zero_hex(fields["CapPrm"])&&zero_hex(fields["CapAmb"]);
 const bool nnp=prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1;
 const bool sec=prctl(PR_GET_SECCOMP,0,0,0,0)==SECCOMP_MODE_FILTER;
 errno=0;auto fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);bool socket_denied=fd==-1&&errno==EPERM;if(fd>=0)close(fd);
 int fds[2]={-1,-1};errno=0;auto rc=socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,fds);bool pair_denied=rc==-1&&errno==EPERM;if(rc==0){close(fds[0]);close(fds[1]);}
 bool pass=geteuid()!=0&&caps&&nnp&&sec&&socket_denied&&pair_denied;
 auto b=[](bool x){return x?"true":"false";};
 std::cout<<"{\"schema\":\"aegis.worker.guard/1\",\"executed\":true,\"nonroot\":"<<b(geteuid()!=0)<<",\"capabilities_zero\":"<<b(caps)<<",\"no_new_privs\":"<<b(nnp)<<",\"seccomp_filter\":"<<b(sec)<<",\"socket_denied\":"<<b(socket_denied)<<",\"socketpair_denied\":"<<b(pair_denied)<<",\"full_namespace_isolation_proven\":false,\"pass\":"<<b(pass)<<"}\n";
 return pass?0:1;
}
