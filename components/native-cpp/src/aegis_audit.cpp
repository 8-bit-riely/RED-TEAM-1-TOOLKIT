#include <openssl/evp.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <dirent.h>
#include <unistd.h>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <array>
#include <algorithm>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <stdexcept>
#include <utility>

namespace {
constexpr uint64_t max_file=64ull*1024*1024, max_total=512ull*1024*1024;
constexpr size_t max_entries=10000, max_depth=32, max_manifest=2*1024*1024;
struct Fd {
 int n=-1; explicit Fd(int v=-1):n(v){} ~Fd(){if(n>=0)close(n);}
 Fd(const Fd&)=delete; Fd& operator=(const Fd&)=delete;
 Fd(Fd&& x) noexcept:n(std::exchange(x.n,-1)){}
 Fd& operator=(Fd&& x) noexcept{if(this!=&x){if(n>=0)close(n);n=std::exchange(x.n,-1);}return *this;}
 explicit operator bool() const{return n>=0;}
};
struct Issue { std::string kind,path; };
struct Scan {std::map<std::string,struct stat> files; std::vector<Issue> issues; size_t entries=0; bool incomplete=false;};
bool safe_component(const std::string& x){
 if(x.empty()||x=="."||x==".."||x.size()>255)return false;
 for(unsigned char c:x) if(c<32||c==127||c=='\\')return false;
 return true;
}
std::vector<std::string> split(const std::string& path) {
 if(path.empty()||path.size()>4096||path.front()=='/'||path.back()=='/')throw std::runtime_error("invalid relative path");
 std::vector<std::string> out;
 for(size_t a=0;a<path.size();) {size_t b=path.find('/',a);if(b==std::string::npos)b=path.size();auto part=path.substr(a,b-a);if(!safe_component(part))throw std::runtime_error("invalid path component");out.push_back(part);a=b+1;}
 if(out.size()>max_depth)throw std::runtime_error("path depth exceeded");
 return out;
}
void add(Scan& s,std::string kind,std::string path){s.issues.push_back({std::move(kind),std::move(path)});}
bool same_id(const struct stat& a,const struct stat& b){return a.st_dev==b.st_dev&&a.st_ino==b.st_ino;}
bool same_snapshot(const struct stat& a,const struct stat& b){return same_id(a,b)&&a.st_size==b.st_size&&a.st_mode==b.st_mode&&a.st_nlink==b.st_nlink&&a.st_mtim.tv_sec==b.st_mtim.tv_sec&&a.st_mtim.tv_nsec==b.st_mtim.tv_nsec&&a.st_ctim.tv_sec==b.st_ctim.tv_sec&&a.st_ctim.tv_nsec==b.st_ctim.tv_nsec;}
void walk(int fd,const std::string& base,dev_t device,size_t depth,Scan& s,bool perms){
 if(depth>=max_depth){add(s,"depth_limit",base);s.incomplete=true;return;}
 Fd copy(dup(fd)); if(!copy){add(s,"directory_unreadable",base);s.incomplete=true;return;}
 DIR* dir=fdopendir(copy.n);if(!dir){add(s,"directory_unreadable",base);s.incomplete=true;return;}copy.n=-1;
 std::vector<std::string> names;
 errno=0;while(auto* e=readdir(dir)){std::string n=e->d_name;if(n!="."&&n!=".."){if(names.size()+s.entries>=max_entries){add(s,"entry_limit",base);s.incomplete=true;break;}names.push_back(n);}errno=0;}
 if(errno){add(s,"directory_read_error",base);s.incomplete=true;}
 closedir(dir); std::sort(names.begin(),names.end());
 for(auto& n:names) {
  if(++s.entries>max_entries){add(s,"entry_limit",base);s.incomplete=true;break;}
  std::string p=base.empty()?n:base+"/"+n;
  if(!safe_component(n)){add(s,"unsafe_name",p);s.incomplete=true;continue;}
  struct stat st{}; if(fstatat(fd,n.c_str(),&st,AT_SYMLINK_NOFOLLOW)){add(s,"stat_failed",p);s.incomplete=true;continue;}
  if(S_ISLNK(st.st_mode)){add(s,"symlink",p);continue;}
  if(st.st_dev!=device){add(s,"cross_device",p);s.incomplete=true;continue;}
  if(perms && (st.st_mode&S_IWOTH))add(s,"world_writable",p);
  if(perms && (st.st_mode&S_IWGRP))add(s,"group_writable",p);
  if(perms && (st.st_mode&(S_ISUID|S_ISGID)) && S_ISREG(st.st_mode))add(s,"privileged_mode",p);
  if(S_ISDIR(st.st_mode)){Fd child(openat(fd,n.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));struct stat cur{};if(!child||fstat(child.n,&cur)||!same_id(cur,st)||cur.st_dev!=device){add(s,"directory_changed_or_denied",p);s.incomplete=true;continue;}walk(child.n,p,device,depth+1,s,perms);}
  else if(S_ISREG(st.st_mode)){s.files.emplace(p,st);if(st.st_nlink!=1)add(s,"hardlink",p);}
  else add(s,"special_file",p);
 }
}
Fd open_scoped(int root,const std::string& p,dev_t device){
 auto parts=split(p);Fd cur(dup(root));if(!cur)throw std::runtime_error("dup failed");
 for(size_t i=0;i<parts.size();++i){
  bool last=i+1==parts.size();Fd nxt(openat(cur.n,parts[i].c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK|(last?0:O_DIRECTORY)));if(!nxt)throw std::runtime_error("open rejected");
  struct stat st{};if(fstat(nxt.n,&st)||st.st_dev!=device||(!last&&!S_ISDIR(st.st_mode))||(last&&(!S_ISREG(st.st_mode)||st.st_nlink!=1)))throw std::runtime_error("file type or boundary rejected");
  cur=std::move(nxt);
 }
 return cur;
}
std::string read_manifest(int root,dev_t dev,const struct stat& expected){
 auto fd=open_scoped(root,"SHA256SUMS",dev);struct stat before{},after{};
 if(fstat(fd.n,&before)||!same_snapshot(before,expected)||before.st_size<0||uint64_t(before.st_size)>max_manifest)throw std::runtime_error("unsafe manifest size or changed");
 std::string out;std::array<char,8192>b{};
 for(;;){ssize_t n=read(fd.n,b.data(),b.size());if(n<0&&errno==EINTR)continue;if(n<0)throw std::runtime_error("manifest read failed");if(!n)break;if(out.size()+size_t(n)>max_manifest)throw std::runtime_error("manifest limit");out.append(b.data(),size_t(n));}
 if(fstat(fd.n,&after)||!same_snapshot(before,after)||out.size()!=uint64_t(before.st_size))throw std::runtime_error("manifest changed");
 return out;
}
std::string digest(int root,const std::string& p,const struct stat& expected,dev_t dev,uint64_t& budget){
 auto fd=open_scoped(root,p,dev);struct stat before{},after{};
 if(fstat(fd.n,&before)||!same_snapshot(before,expected)||before.st_size<0||uint64_t(before.st_size)>max_file||uint64_t(before.st_size)>budget)throw std::runtime_error("file changed or size limit");
 using Context=EVP_MD_CTX*; Context ctx=EVP_MD_CTX_new();if(!ctx)throw std::runtime_error("digest allocation");
 struct Guard {Context p;~Guard(){EVP_MD_CTX_free(p);}}guard{ctx};
 if(!EVP_DigestInit_ex(ctx,EVP_sha256(),nullptr))throw std::runtime_error("digest init");
 std::array<unsigned char,65536>b{};uint64_t total=0;
 for(;;){ssize_t n=read(fd.n,b.data(),b.size());if(n<0&&errno==EINTR)continue;if(n<0)throw std::runtime_error("read failed");if(!n)break;total+=uint64_t(n);if(total>uint64_t(before.st_size)||total>budget)throw std::runtime_error("read bound");if(!EVP_DigestUpdate(ctx,b.data(),size_t(n)))throw std::runtime_error("digest update");}
 if(fstat(fd.n,&after)||!same_snapshot(before,after)||total!=uint64_t(before.st_size))throw std::runtime_error("file changed");
 budget-=total;std::array<unsigned char,EVP_MAX_MD_SIZE>out{};unsigned int len=0;if(!EVP_DigestFinal_ex(ctx,out.data(),&len)||len!=32)throw std::runtime_error("digest final");
 const char* hex="0123456789abcdef";std::string result;for(unsigned i=0;i<len;++i){result+=hex[out[i]>>4];result+=hex[out[i]&15];}return result;
}
bool hex64(const std::string&s){return s.size()==64&&std::all_of(s.begin(),s.end(),[](unsigned char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');});}
std::map<std::string,std::string> parse(const std::string& data,Scan& s){
 std::map<std::string,std::string> result;size_t line=0;
 for(size_t a=0;a<data.size();){auto b=data.find('\n',a);if(b==std::string::npos)b=data.size();auto row=data.substr(a,b-a);a=b+1;++line;
  if(row.empty())continue;
  std::string label="line "+std::to_string(line);
  if(row.size()<67||row[64]!=' '||(row[65]!=' '&&row[65]!='*')||!hex64(row.substr(0,64))){add(s,"malformed_manifest",label);continue;}
  auto p=row.substr(66);try{split(p);}catch(...){add(s,"unsafe_manifest_path",label);continue;}
  if(p=="SHA256SUMS"){add(s,"manifest_self_reference",label);continue;}
  if(!result.emplace(p,row.substr(0,64)).second)add(s,"duplicate_manifest_entry",p);
  if(result.size()>max_entries){add(s,"manifest_entry_limit",label);s.incomplete=true;break;}
 }
 if(result.empty())add(s,"empty_manifest","SHA256SUMS");
 return result;
}
void jsonstr(const std::string& s){std::cout<<'"';for(unsigned char c:s){if(c=='"'||c=='\\')std::cout<<'\\'<<char(c);else if(c<32||c>=127){char b[7];std::snprintf(b,sizeof b,"\\u%04x",unsigned(c));std::cout<<b;}else std::cout<<char(c);}std::cout<<'"';}
void report(const char* mode,const Scan& s,size_t matched,size_t expected){
 std::cout<<"{\"schema\":\"aegis.native.audit/1\",\"mode\":";jsonstr(mode);std::cout<<",\"entries\":"<<s.entries<<",\"regular_files\":"<<s.files.size()<<",\"matched\":"<<matched<<",\"manifest_entries\":"<<expected<<",\"incomplete\":"<<(s.incomplete?"true":"false")<<",\"issues\":[";
 bool first=true;for(auto& i:s.issues){if(!first)std::cout<<',';first=false;std::cout<<"{\"kind\":";jsonstr(i.kind);std::cout<<",\"path\":";jsonstr(i.path);std::cout<<'}';}std::cout<<"]}\n";
}
}
int main(int argc,char** argv){
 if(argc!=3||(std::string(argv[1])!="integrity"&&std::string(argv[1])!="exposure")){std::cerr<<"usage: aegis-audit {integrity|exposure} OWNED_DIRECTORY\n";return 2;}
 bool exp=std::string(argv[1])=="exposure";Scan s;size_t matched=0,expected=0;
 // Linux: no symlink at the selected root, and no traversal of child symlinks.
 Fd root(open(argv[2],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));struct stat st{};
 if(!root||fstat(root.n,&st)){add(s,"root_unavailable",".");s.incomplete=true;report(argv[1],s,0,0);return 2;}
 if(exp){if(st.st_mode&S_IWOTH)add(s,"world_writable",".");if(st.st_mode&S_IWGRP)add(s,"group_writable",".");}
 walk(root.n,"",st.st_dev,0,s,exp);
 if(!exp){
  auto it=s.files.find("SHA256SUMS");
  if(it==s.files.end())add(s,"manifest_missing","SHA256SUMS");
  else try{
   auto m=parse(read_manifest(root.n,st.st_dev,it->second),s);expected=m.size();uint64_t budget=max_total;
   for(auto& [p,h]:m){auto f=s.files.find(p);if(f==s.files.end()){add(s,"manifest_file_missing",p);continue;}try{if(digest(root.n,p,f->second,st.st_dev,budget)==h)++matched;else add(s,"digest_mismatch",p);}catch(...){add(s,"file_unverifiable",p);s.incomplete=true;}}
   for(auto& [p,unused]:s.files)if(p!="SHA256SUMS"&&!m.count(p))add(s,"unlisted_file",p);
  }catch(...){add(s,"manifest_unverifiable","SHA256SUMS");s.incomplete=true;}
 }
 report(argv[1],s,matched,expected);
 return s.incomplete?2:(s.issues.empty()?0:1);
}
