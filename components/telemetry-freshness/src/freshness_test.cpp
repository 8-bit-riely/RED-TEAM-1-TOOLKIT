#include "telemetry_freshness.hpp"
#include <iostream>
#include <limits>
using namespace aegis;
Observation obs(uint64_t epoch,uint64_t seq,uint64_t scrape,uint64_t src_seq,uint64_t source,unsigned bps=6100){return {epoch,seq,scrape,src_seq,source,bps};}
int main(){
 unsigned n=0,p=0;auto t=[&](const char* name,bool ok){++n;p+=unsigned(ok);std::cout<<name<<": "<<(ok?"PASS":"FAIL")<<'\n';};
 {FreshnessGuard g(1,100);auto a=g.accept(obs(1,1,10,1,9),10);auto b=g.accept(obs(1,2,20,2,19),20);t("unchanged-value-fresh-source",a.may_count_healthy&&b.may_count_healthy);}
 {FreshnessGuard g(1,100);g.accept(obs(1,1,10,1,9),10);auto a=g.accept(obs(1,2,20,1,9),20);t("recent-cache-not-fresh",a.state==Freshness::cached&&!a.may_count_healthy&&a.gap_open);}
 {FreshnessGuard g(1,100);g.accept(obs(1,1,10,1,9),10);auto a=g.accept(obs(1,2,120,1,9),120);t("scrape-success-older-device-sample",a.state==Freshness::unknown&&a.gap_open);}
 {FreshnessGuard g(1,100);auto a=obs(1,1,10,1,9);a.source_ms.reset();t("missing-source-timestamp",g.accept(a,10).state==Freshness::unknown);}
 {FreshnessGuard g(1,100);auto a=obs(1,1,10,1,9);a.source_seq.reset();t("missing-source-identity",g.accept(a,10).state==Freshness::unknown);}
 {FreshnessGuard g(1,100);g.accept(obs(1,1,10,1,9),10);auto a=g.accept(obs(1,2,20,1,9,6200),20);t("cached-identity-changed-value",a.state==Freshness::unknown);}
 {FreshnessGuard g(1,100);g.accept(obs(1,1,10,1,9),10);t("unsignaled-collector-epoch",g.accept(obs(2,1,20,2,19),20).state==Freshness::unknown);}
 {FreshnessGuard g(1,100);g.accept(obs(1,1,10,1,9),10);bool restart=g.collector_restart(2,30);auto cache=g.accept(obs(2,1,40,1,9),40);auto r=g.accept(obs(2,2,70,2,69),70);t("restart-does-not-refresh-cache",restart&&cache.state==Freshness::cached&&!cache.may_count_healthy);t("restart-fresh-sample-closes-gap-with-duration",r.may_count_healthy&&r.last_closed_gap_ms==40&&r.total_closed_gap_ms==40&&!r.gap_open);}
 {FreshnessGuard g(1,100);g.accept(obs(1,1,10,1,9),10);g.tick(120);auto r=g.accept(obs(1,2,200,2,199),200);t("unknown-gap-duration",r.may_count_healthy&&r.last_closed_gap_ms==80&&r.total_closed_gap_ms==80);}
 {FreshnessGuard g(1,100);g.accept(obs(1,1,10,1,9),10);g.tick(120);g.accept(obs(1,2,200,2,199),200);g.tick(310);auto r=g.accept(obs(1,3,330,3,329),330);t("recovery-does-not-erase-prior-gap",r.last_closed_gap_ms==20&&r.total_closed_gap_ms==100);}
 {FreshnessGuard g(1,100);g.accept(obs(1,1,10,1,9),10);t("source-sequence-rollback",g.accept(obs(1,2,20,0,19),20).state==Freshness::unknown);}
 {FreshnessGuard g(1,100);g.accept(obs(1,1,10,1,9),10);t("future-source-timestamp",g.accept(obs(1,2,20,2,21),21).state==Freshness::unknown);}
 {FreshnessGuard g(1,100);g.accept(obs(1,1,10,1,9),10);t("scrape-sequence-gap",g.accept(obs(1,3,20,2,19),20).state==Freshness::unknown);}
 {FreshnessGuard g(1,100);g.accept(obs(1,1,10,1,9),10);t("clock-backwards",g.tick(5).state==Freshness::unknown);}
 {FreshnessGuard g(1,100);g.accept(obs(1,1,10,1,9),10);auto a=g.tick(20);t("tick-not-independent-sample",a.state==Freshness::cached&&!a.may_count_healthy);}
 {FreshnessGuard g(1,100);auto a=g.accept(obs(1,1,10,1,9,10001),10);t("invalid-value-rejected",a.state==Freshness::unknown);}
 std::cout<<p<<"/"<<n<<" controls passed\n";return p==n?0:1;
}
