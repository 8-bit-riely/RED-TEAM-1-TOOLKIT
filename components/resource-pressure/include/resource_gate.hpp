#pragma once
#include <cstdint>
#include <mutex>
#include <map>
#include <optional>
#include <limits>
#include <memory>
namespace aegis {
struct Resources {
 uint64_t ram_bytes=0,vram_bytes=0,cpu_slots=0;
 bool operator==(const Resources&)const=default;
};
class ResourceGate;
class Ticket {
 friend class ResourceGate;
 uint64_t id_;
 std::shared_ptr<const int> owner_;
 Ticket(uint64_t id,std::shared_ptr<const int> owner):id_(id),owner_(std::move(owner)){}
public:
 Ticket(const Ticket&)=default;
 Ticket(Ticket&&)=default;
 Ticket& operator=(const Ticket&)=default;
 Ticket& operator=(Ticket&&)=default;
};
class ResourceGate {
 std::mutex mutex_;
 Resources cap_, used_{};
 uint64_t serial_=0;
 std::map<uint64_t,Resources> reservations_;
 size_t max_live_;
 std::shared_ptr<const int> owner_=std::make_shared<const int>(0);
 static bool fits(uint64_t n,uint64_t used,uint64_t cap){return used<=cap&&n<=cap-used;}
public:
 explicit ResourceGate(Resources cap,size_t max_live=1024):cap_(cap),max_live_(max_live){}
 ResourceGate(const ResourceGate&)=delete;
 ResourceGate& operator=(const ResourceGate&)=delete;
 std::optional<Ticket> reserve(Resources n) {
  std::lock_guard lock(mutex_);
  if((!n.ram_bytes&&!n.vram_bytes&&!n.cpu_slots)||reservations_.size()>=max_live_||serial_==std::numeric_limits<uint64_t>::max())return std::nullopt;
  if(!fits(n.ram_bytes,used_.ram_bytes,cap_.ram_bytes)||!fits(n.vram_bytes,used_.vram_bytes,cap_.vram_bytes)||!fits(n.cpu_slots,used_.cpu_slots,cap_.cpu_slots))return std::nullopt;
  const auto id=serial_+1;
  // Allocate receipt before accounting; a failed map allocation changes no state.
  reservations_.emplace(id,n);serial_=id;
  used_.ram_bytes+=n.ram_bytes;used_.vram_bytes+=n.vram_bytes;used_.cpu_slots+=n.cpu_slots;
  return Ticket{id,owner_};
 }
 bool release(Ticket t) {
  std::lock_guard lock(mutex_);if(t.owner_!=owner_)return false;auto it=reservations_.find(t.id_);if(it==reservations_.end())return false;
  auto n=it->second;
  used_.ram_bytes-=n.ram_bytes;used_.vram_bytes-=n.vram_bytes;used_.cpu_slots-=n.cpu_slots;
  reservations_.erase(it);return true;
 }
 Resources used() {
  std::lock_guard lock(mutex_);return used_;
 }
};
// Admission budget from an externally verified free-VRAM reading, reserving fixed safety headroom.
// This is arithmetic and bookkeeping, NOT a GPU driver memory-quota API.
inline uint64_t gpu_budget(uint64_t free,uint64_t headroom) noexcept{return free>headroom?free-headroom:0;}
}
