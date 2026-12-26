#pragma once
#include <cstdint>
#include <optional>
#include <limits>
namespace aegis {
enum class Freshness{fresh,cached,unknown};
struct Observation {
 uint64_t collector_epoch, scrape_seq, scrape_ms;
 std::optional<uint64_t> source_seq, source_ms;
 unsigned usage_bps;
};
struct Outcome {
 Freshness state;
 bool may_count_healthy; // Not an admission decision; resource policy must also pass.
 std::optional<uint64_t> last_closed_gap_ms;
 uint64_t total_closed_gap_ms;
 bool gap_open;
};
class FreshnessGuard {
 uint64_t epoch_, max_age_, scrape_seq_=0, scrape_ms_=0, now_=0, last_source_ms_=0,last_source_seq_=0,total_gap_=0;
 unsigned last_usage_=0;
 bool observed_=false,seen_source_=false;
 std::optional<uint64_t> gap_start_,last_gap_;
 void gap(uint64_t now){if(!gap_start_)gap_start_=now;}
 void close_gap(uint64_t now){if(gap_start_){
   uint64_t elapsed=now-*gap_start_;
   last_gap_=elapsed;
   total_gap_=elapsed>std::numeric_limits<uint64_t>::max()-total_gap_?std::numeric_limits<uint64_t>::max():total_gap_+elapsed;
   gap_start_.reset();
 }}
 Outcome result(Freshness s)const{return {s,s==Freshness::fresh,last_gap_,total_gap_,gap_start_.has_value()};}
public:
 explicit FreshnessGuard(uint64_t trusted_epoch,uint64_t max_source_age_ms):epoch_(trusted_epoch),max_age_(max_source_age_ms){}
 // Called by a trusted independent lifecycle controller only, never inferred from self-reported counters.
 bool collector_restart(uint64_t new_epoch,uint64_t now){
  if(!new_epoch||new_epoch<=epoch_|| (observed_&&now<now_))return false;
  epoch_=new_epoch;scrape_seq_=0;scrape_ms_=0;now_=now;observed_=true;gap(now);
  // Preserve previous device watermark. A collector restart must not make an old device sample fresh.
  return true;
 }
 Outcome accept(const Observation& x,uint64_t now){
  if(observed_&&now<now_){gap(now_);return result(Freshness::unknown);}
  now_=now;observed_=true;
  if(x.collector_epoch!=epoch_||!x.scrape_seq||scrape_seq_==std::numeric_limits<uint64_t>::max()||
     x.scrape_seq!=scrape_seq_+1||x.scrape_ms>now||
     (scrape_seq_&&x.scrape_ms<scrape_ms_)||now-x.scrape_ms>max_age_||
     x.usage_bps>10000){gap(now);return result(Freshness::unknown);}
  // Valid scrape continuity alone never establishes valid device data.
  scrape_seq_=x.scrape_seq;scrape_ms_=x.scrape_ms;
  if(!x.source_seq||!x.source_ms||!*x.source_seq||*x.source_ms>x.scrape_ms||now-*x.source_ms>max_age_){gap(now);return result(Freshness::unknown);}
  if(seen_source_){
   if(*x.source_ms<last_source_ms_||*x.source_seq<last_source_seq_){gap(now);return result(Freshness::unknown);}
   if(*x.source_seq==last_source_seq_){
    if(*x.source_ms!=last_source_ms_||x.usage_bps!=last_usage_){gap(now);return result(Freshness::unknown);}
    // Cached reading may be recent, but cannot count as another independent healthy observation.
    gap(now);return result(Freshness::cached);
   }
  }
  last_source_ms_=*x.source_ms;last_source_seq_=*x.source_seq;last_usage_=x.usage_bps;seen_source_=true;close_gap(now);
  return result(Freshness::fresh);
 }
 Outcome tick(uint64_t now){
  if(observed_&&now<now_){gap(now_);return result(Freshness::unknown);}
  now_=now;observed_=true;
  if(!seen_source_||now-last_source_ms_>max_age_||gap_start_){gap(now);return result(Freshness::unknown);}
  // Tick sees no independent source event; cannot advance a healthy-sample count.
  return result(Freshness::cached);
 }
};
} // namespace aegis
