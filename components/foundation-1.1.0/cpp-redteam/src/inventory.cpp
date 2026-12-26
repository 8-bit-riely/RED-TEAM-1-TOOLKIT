#include "inventory.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>
#if defined(__linux__)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {
class Rejected : public std::runtime_error { public: using std::runtime_error::runtime_error; };
constexpr std::size_t MAX_BYTES = 2 * 1024 * 1024;
constexpr std::size_t MAX_RECORDS = 10000;
constexpr std::size_t MAX_LINE = 512;
const std::string HEADER = "asset_id\taddress\ttransport\tport\tservice";
struct Key {
    std::string asset, address, transport;
    unsigned port;
    bool operator<(const Key& r) const {
        return std::tie(asset,address,transport,port) < std::tie(r.asset,r.address,r.transport,r.port);
    }
};
using Data = std::map<Key,std::string>;
// All path components are explicitly supplied, non-hidden, and not symlinks.
// On Linux the descriptor-relative walk prevents ancestor-symlink traversal.
std::vector<std::string> path_components(const std::string& path) {
    if (path.empty() || path.size() > 4096 || path.find('\0') != std::string::npos)
        throw Rejected("invalid input path");
    if (path.back() == '/')
        throw Rejected("input path must name a file");
    std::vector<std::string> parts;
    std::size_t pos = path.front() == '/' ? 1 : 0;
    while (pos < path.size()) {
        const auto slash = path.find('/', pos);
        auto part = path.substr(pos, slash == std::string::npos ? std::string::npos : slash - pos);
        if (part.empty() || part.size() > 255)
            throw Rejected("invalid input path component");
        // Permit a conventional leading ./, but no traversal or hidden paths.
        if (part == "." && parts.empty() && pos == 0 && slash != std::string::npos) {
            pos = slash + 1;
            continue;
        }
        if (part.front() == '.')
            throw Rejected("hidden paths and dot traversal are denied");
        for (const unsigned char c : part) {
            if (c < 0x20 || c == 0x7f)
                throw Rejected("control character in input path");
        }
        parts.emplace_back(std::move(part));
        if (slash == std::string::npos)
            break;
        pos = slash + 1;
    }
    if (parts.empty())
        throw Rejected("input path must name a file");
    return parts;
}

#if defined(__linux__)
class Fd {
    int fd_;
public:
    explicit Fd(int fd = -1) : fd_(fd) {}
    ~Fd() { if (fd_ >= 0) ::close(fd_); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) {
            if (fd_ >= 0) ::close(fd_);
            fd_ = other.fd_;
            other.fd_ = -1;
        }
        return *this;
    }
    int get() const { return fd_; }
};

bool same_stat(const struct stat& a, const struct stat& b) {
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino &&
           a.st_size == b.st_size &&
           a.st_mtim.tv_sec == b.st_mtim.tv_sec &&
           a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
           a.st_ctim.tv_sec == b.st_ctim.tv_sec &&
           a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}

std::string read_file(const std::string& path) {
    const auto parts = path_components(path);
    Fd directory(::open(path.front() == '/' ? "/" : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (directory.get() < 0)
        throw Rejected("could not open base directory");
    for (std::size_t i = 0; i + 1 < parts.size(); ++i) {
        Fd next(::openat(directory.get(), parts[i].c_str(),
                         O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
        if (next.get() < 0)
            throw Rejected("directory is inaccessible or not a regular directory");
        directory = std::move(next);
    }
    // Inspect before open to avoid opening special files; verify the inode after
    // open to detect replacement between checks. Nonblocking avoids FIFO waits.
    struct stat named{};
    if (::fstatat(directory.get(), parts.back().c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(named.st_mode))
        throw Rejected("input must be an accessible regular file, not a symlink");
    Fd file(::openat(directory.get(), parts.back().c_str(),
                     O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (file.get() < 0)
        throw Rejected("could not open regular file");
    struct stat before{}, after{};
    if (::fstat(file.get(), &before) != 0 || !S_ISREG(before.st_mode) ||
        !same_stat(named, before))
        throw Rejected("input changed during validation");
    if (before.st_size < 0 || static_cast<unsigned long long>(before.st_size) > MAX_BYTES)
        throw Rejected("inventory exceeds byte limit");
    std::string data;
    data.reserve(static_cast<std::size_t>(before.st_size));
    char chunk[8192];
    for (;;) {
        auto n = ::read(file.get(), chunk, sizeof(chunk));
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            throw Rejected("could not read input file");
        if (n == 0)
            break;
        if (data.size() + static_cast<std::size_t>(n) > MAX_BYTES)
            throw Rejected("inventory exceeds byte limit");
        data.append(chunk, static_cast<std::size_t>(n));
    }
    if (::fstat(file.get(), &after) != 0 || !same_stat(before, after) ||
        data.size() != static_cast<std::size_t>(before.st_size))
        throw Rejected("input changed while being read");
    return data;
}
#else
std::string read_file(const std::string&) {
    throw Rejected("safe descriptor-relative snapshot reads are currently supported only on Linux");
}
#endif

bool token(const std::string& s,std::size_t max,bool address=false) {
    if(s.empty() || s.size()>max) return false;
    for(unsigned char ch: s) {
        bool alnum=(ch>='a'&&ch<='z')||(ch>='A'&&ch<='Z')||(ch>='0'&&ch<='9');
        if(!alnum && ch!='-' && ch!='_' && ch!='.' && !(address&&(ch==':'||ch=='%'))) return false;
    }
    return true;
}
unsigned parse_port(const std::string& s) {
    if(s.empty()||s.size()>5||(s.size()>1&&s[0]=='0')) throw Rejected("invalid port");
    unsigned p=0;
    for(char ch:s) {
        if(ch<'0'||ch>'9') throw Rejected("invalid port");
        p=p*10+static_cast<unsigned>(ch-'0');
    }
    if(p>65535) throw Rejected("port outside range");
    return p;
}
Data parse(const std::string& input) {
    if(input.size()>MAX_BYTES) throw Rejected("input exceeds size limit");
    std::istringstream stream(input);
    std::string line;
    std::size_t n=0;
    Data data;
    while(std::getline(stream,line)) {
        ++n;
        if(!line.empty()&&line.back()=='\r') line.pop_back();
        if(line.size()>MAX_LINE) throw Rejected("line exceeds size limit");
        if(n==1) {
            if(line!=HEADER) throw Rejected("missing exact TSV header");
            continue;
        }
        if(n>MAX_RECORDS+1) throw Rejected("record limit exceeded");
        std::vector<std::string> fields;
        std::size_t start=0;
        for(std::size_t i=0;i<=line.size();++i) {
            if(i==line.size()||line[i]=='\t') {
                fields.push_back(line.substr(start,i-start));
                start=i+1;
            }
        }
        if(fields.size()!=5) throw Rejected("record must have five fields");
        if(!token(fields[0],64)||!token(fields[1],128,true)||!token(fields[4],64))
            throw Rejected("invalid token");
        unsigned port=parse_port(fields[3]);
        if(fields[2]=="none") {
            if(port!=0||fields[4]!="-") throw Rejected("asset-only record requires none,0,-");
        } else if((fields[2]!="tcp" && fields[2]!="udp" && fields[2]!="sctp") || port==0) {
            throw Rejected("invalid transport or port");
        }
        Key key{fields[0],fields[1],fields[2],port};
        if(!data.emplace(key,fields[4]).second) throw Rejected("duplicate observation key");
    }
    if(n==0) throw Rejected("empty input");
    return data;
}
void quote(std::ostream& out,const std::string& str) {
    out << '"';
    for(auto ch:str) {
        if(ch=='"'||ch=='\\') out << '\\';
        out << ch;
    }
    out << '"';
}
void key_json(std::ostream& out,const Key& k) {
    out << "\"asset_id\":";quote(out,k.asset);
    out << ",\"address\":";quote(out,k.address);
    out << ",\"transport\":";quote(out,k.transport);
    out << ",\"port\":"<<k.port;
}
void row_json(std::ostream& out,const Key& k,const std::string& s) {
    out<<'{';key_json(out,k);out<<",\"service\":";quote(out,s);out<<'}';
}
std::set<std::string> asset_ids(const Data& data) {
    std::set<std::string> ids;
    for(const auto& entry:data) ids.insert(entry.first.asset);
    return ids;
}
void names(std::ostream& out,const std::set<std::string>& source,const std::set<std::string>& other) {
    bool first=true; out<<'[';
    for(const auto& name:source) if(!other.count(name)) {
        if(!first) out<<',';
        first=false;quote(out,name);
    }
    out<<']';
}
void listing(std::ostream& out,const Data& a) {
    out<<"{\"schema\":\"jim.aegis.inventory/1\",\"mode\":\"passive-record-analysis\","
         "\"asset_count\":"<<asset_ids(a).size()<<",\"record_count\":"<<a.size()<<",\"observations\":[";
    bool first=true;
    for(const auto& [k,s]:a) {
        if(!first)out<<',';
        first=false;row_json(out,k,s);
    }
    out<<"],\"scope\":\"supplied-file-only\",\"network_requests\":0}\n";
}
void difference(std::ostream& out,const Data& a,const Data& b) {
    const auto assets_a=asset_ids(a),assets_b=asset_ids(b);
    std::size_t added=0,removed=0,changed=0;
    out<<"{\"schema\":\"jim.aegis.inventory-diff/1\",\"mode\":\"passive-record-analysis\",\"new_asset_ids\":";
    names(out,assets_b,assets_a);
    out<<",\"missing_asset_ids\":";names(out,assets_a,assets_b);
    out<<",\"new_observations\":[";
    bool first=true;
    for(const auto& [k,s]:b) if(!a.count(k)) {
        if(!first)out<<',';
        first=false;++added;row_json(out,k,s);
    }
    out<<"],\"missing_observations\":[";
    first=true;
    for(const auto& [k,s]:a) if(!b.count(k)) {
        if(!first)out<<',';
        first=false;++removed;row_json(out,k,s);
    }
    out<<"],\"changed_service_labels\":[";
    first=true;
    for(const auto& [k,s]:b) {
        auto old=a.find(k);
        if(old!=a.end()&&old->second!=s) {
            if(!first)out<<',';
            first=false;++changed;
            out<<'{';key_json(out,k);out<<",\"before\":";quote(out,old->second);
            out<<",\"after\":";quote(out,s);out<<'}';
        }
    }
    out<<"],\"counts\":{\"before\":"<<a.size()<<",\"after\":"<<b.size()<<",\"added\":"<<added
       <<",\"missing\":"<<removed<<",\"changed\":"<<changed<<"},\"scope\":\"supplied-files-only\",\"network_requests\":0}\n";
}
template<class F> int guarded(F run,std::ostream& out) {
    try { run();return out.good()?0:2; }
    catch(const Rejected& e) {
        out<<"{\"schema\":\"jim.aegis.inventory-error/1\",\"error\":";
        quote(out,e.what());out<<"}\n";return 2;
    } catch(const std::exception&) {
        out<<"{\"schema\":\"jim.aegis.inventory-error/1\",\"error\":\"internal error\"}\n";
        return 2;
    }
}
}
std::string read_local_snapshot_text(const std::string& path) { return read_file(path); }
int inventory_list(const std::string& input,std::ostream& out) {
    return guarded([&]{listing(out,parse(read_file(input)));},out);
}
int inventory_compare(const std::string& before,const std::string& after,std::ostream& out) {
    return guarded([&]{auto a=parse(read_file(before));auto b=parse(read_file(after));difference(out,a,b);},out);
}
int inventory_selftest(std::ostream& out) {
    int passed=0,failed=0;
    auto check=[&](bool ok,const char* id) {out<<(ok?"PASS ":"FAIL ")<<id<<'\n'; if(ok)++passed;else ++failed;};
    auto reject=[&](const std::string& input) {try{(void)parse(input);return false;}catch(const std::exception&){return true;}};
    const auto intro=HEADER+"\n";
    Data a=parse(intro+"alpha\t192.0.2.1\ttcp\t8080\told\nbeta\t192.0.2.2\tnone\t0\t-\n");
    Data b=parse(intro+"alpha\t192.0.2.1\ttcp\t8080\tnew\ngamma\t2001:db8::3\tudp\t53\tdns\n");
    std::ostringstream result;
    difference(result,a,b);
    auto r=result.str();
    check(a.size()==2&&b.size()==2,"parse-two-snapshots");
    check(r.find("\"new_asset_ids\":[\"gamma\"]")!=std::string::npos,"new-asset");
    check(r.find("\"missing_asset_ids\":[\"beta\"]")!=std::string::npos,"missing-asset");
    check(r.find("\"before\":\"old\",\"after\":\"new\"")!=std::string::npos,"changed-service-label");
    check(r.find("\"added\":1,\"missing\":1,\"changed\":1")!=std::string::npos,"change-counts");
    check(parse(HEADER+"\r\na\tb\tnone\t0\t-\r\n").size()==1,"CRLF");
    check(parse(intro).empty(),"header-only-snapshot");
    check(reject("wrong\n"),"bad-header");
    check(reject(intro+"a\tb\ttcp\t70000\tx\n"),"invalid-port");
    check(reject(intro+"a\tb\tnone\t1\t-\n"),"invalid-asset-only");
    check(reject(intro+"a\tb\ttcp\t1\tx\na\tb\ttcp\t1\ty\n"),"duplicate-key");
    check(reject(intro+"a\thttps://external.test\ttcp\t80\tx\n"),"reject-url");
    check(reject(intro+"a\tb\ttcp\t1\tx\textra\n"),"extra-field");
    check(reject(intro+std::string(MAX_LINE+1,'a')+"\n"),"line-bound");
    check(reject(std::string(MAX_BYTES+1,'x')),"file-bound");
    out<<"inventory self-test: "<<passed<<" passed, "<<failed<<" failed\n";
    return failed?1:0;
}
