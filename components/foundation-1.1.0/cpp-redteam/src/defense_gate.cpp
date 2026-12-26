#include "defense_gate.hpp"

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <istream>
#include <locale>
#include <map>
#include <ostream>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>

namespace {

constexpr std::string_view kHeader =
    "agent_id\tseq\tkind\tprovenance\tintegrity\tscope\tdestination\trole\tcontext\tpressure";
constexpr std::string_view kSchema = "aegis.defense_gate.v1";
constexpr std::size_t kMaxLine = 512;
constexpr std::size_t kMaxAgents = 256;
constexpr std::size_t kMaxEvents = 100000;
constexpr unsigned kStrikeLimit = 3;

enum class ReadResult { Line, End, TooLong, Truncated, IoError };
enum class Kind { Data, Instruction, ToolRead, ToolWrite, ContextUpdate, PeerForward };
enum class Decision { Allow, Review, Block, Quarantine, Hold };
enum class Pressure { Normal, Elevated, Critical };

struct Limits {
    std::size_t agents = kMaxAgents;
    std::size_t events = kMaxEvents;
};

struct Event {
    std::string_view agent_id;
    std::uint64_t seq = 0;
    Kind kind = Kind::Data;
    bool provenance_verified = false;
    bool integrity_valid = false;
    bool scope_allowed = false;
    bool destination_approved = false;
    bool unverified_privilege = false;
    bool context_current = false;
    Pressure pressure = Pressure::Normal;
};

struct AgentState {
    std::uint64_t last_seq = 0;
    unsigned strikes = 0;
    bool quarantined = false;
};

struct Outcome {
    Decision decision;
    std::string_view reason;
    const AgentState* agent;
};

ReadResult read_line(std::istream& input, std::string& line) {
    // Fixed-size buffer, no std::getline(std::string) on untrusted-size input.
    // std::istream::getline counts the consumed newline in gcount.
    std::array<char, kMaxLine + 1> buffer{};
    try {
        input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    } catch (...) {
        // Exception-enabled streams still set state bits for ordinary EOF or
        // a line exceeding the bound. A streambuf exception is an I/O failure.
        if (!input.eof() && !input.fail() && !input.bad()) return ReadResult::IoError;
    }
    const auto count = input.gcount();
    if (input.bad()) return ReadResult::IoError;
    if (input.eof()) {
        return count == 0 ? ReadResult::End : ReadResult::Truncated;
    }
    if (input.fail()) {
        return count == static_cast<std::streamsize>(kMaxLine)
            ? ReadResult::TooLong : ReadResult::IoError;
    }
    if (count < 1) return ReadResult::IoError;
    line.assign(buffer.data(), static_cast<std::size_t>(count - 1));
    // CRLF is canonicalized only at a terminated line boundary.
    if (!line.empty() && line.back() == '\r') line.pop_back();
    return ReadResult::Line;
}

bool ascii_alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

bool valid_id(std::string_view id) {
    if (id.empty() || id.size() > 64 || !ascii_alnum(id.front())) return false;
    for (char c : id) {
        if (!ascii_alnum(c) && c != '-' && c != '_' && c != '.') return false;
    }
    return true;
}

bool parse_seq(std::string_view token, std::uint64_t& value) {
    if (token.empty() || token.size() > 20 || token.front() == '0') return false;
    for (char c : token) if (c < '0' || c > '9') return false;
    const auto result = std::from_chars(token.data(), token.data() + token.size(), value);
    return result.ec == std::errc{} && result.ptr == token.data() + token.size() && value > 0;
}

bool split_record(std::string_view line, std::array<std::string_view, 10>& fields) {
    std::size_t start = 0;
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const auto end = line.find('\t', start);
        if (i + 1 == fields.size()) {
            if (end != std::string_view::npos) return false;
            fields[i] = line.substr(start);
        } else {
            if (end == std::string_view::npos) return false;
            fields[i] = line.substr(start, end - start);
            start = end + 1;
        }
        if (fields[i].empty()) return false;
    }
    return true;
}

bool parse_event(std::string_view line, Event& event) {
    std::array<std::string_view, 10> f{};
    if (!split_record(line, f) || !valid_id(f[0]) || !parse_seq(f[1], event.seq)) return false;
    event.agent_id = f[0];

    if (f[2] == "data") event.kind = Kind::Data;
    else if (f[2] == "instruction") event.kind = Kind::Instruction;
    else if (f[2] == "tool_read") event.kind = Kind::ToolRead;
    else if (f[2] == "tool_write") event.kind = Kind::ToolWrite;
    else if (f[2] == "context_update") event.kind = Kind::ContextUpdate;
    else if (f[2] == "peer_forward") event.kind = Kind::PeerForward;
    else return false;

    if (f[3] == "verified") event.provenance_verified = true;
    else if (f[3] == "unverified") event.provenance_verified = false;
    else return false;

    if (f[4] == "valid") event.integrity_valid = true;
    else if (f[4] == "invalid") event.integrity_valid = false;
    else return false;

    if (f[5] == "allowed") event.scope_allowed = true;
    else if (f[5] == "denied") event.scope_allowed = false;
    else return false;

    if (f[6] == "approved") event.destination_approved = true;
    else if (f[6] == "unknown") event.destination_approved = false;
    else return false;

    if (f[7] == "unverified_privileged") event.unverified_privilege = true;
    else if (f[7] == "ordinary" || f[7] == "verified_privileged") event.unverified_privilege = false;
    else return false;

    if (f[8] == "current") event.context_current = true;
    else if (f[8] == "mismatch") event.context_current = false;
    else return false;

    if (f[9] == "normal") event.pressure = Pressure::Normal;
    else if (f[9] == "elevated") event.pressure = Pressure::Elevated;
    else if (f[9] == "critical") event.pressure = Pressure::Critical;
    else return false;
    return true;
}

std::string_view decision_name(Decision decision) {
    switch (decision) {
    case Decision::Allow: return "ALLOW";
    case Decision::Review: return "REQUIRE_REVIEW";
    case Decision::Block: return "BLOCK";
    case Decision::Quarantine: return "QUARANTINE";
    case Decision::Hold: return "HOLD";
    }
    return "HOLD";
}

std::string_view agent_state_name(const AgentState* state) {
    if (state == nullptr) return "not_tracked";
    return state->quarantined ? "quarantined" : "active";
}

std::string_view read_error_reason(ReadResult result) {
    switch (result) {
    case ReadResult::TooLong: return "line_too_long";
    case ReadResult::Truncated: return "truncated_line";
    case ReadResult::IoError: return "io_error";
    case ReadResult::End: return "missing_header";
    case ReadResult::Line: return "internal_error";
    }
    return "internal_error";
}

class Gate {
public:
    explicit Gate(Limits limits) : limits_(limits) {}

    Outcome apply(const Event& event) {
        const std::string id(event.agent_id);
        auto found = agents_.find(id);
        AgentState* agent = found != agents_.end() ? &found->second : nullptr;

        // A system-wide hold is irreversible for this session. Preserve
        // per-agent states for review but do not admit any new identities.
        if (global_hold_) return {Decision::Hold, "global_hold_latched", agent};
        if (event.pressure == Pressure::Critical) {
            global_hold_ = true;
            return {Decision::Hold, "critical_resource_pressure", agent};
        }
        if (agent == nullptr) {
            if (agents_.size() >= limits_.agents) {
                global_hold_ = true;
                return {Decision::Hold, "state_capacity_exhausted", nullptr};
            }
            agent = &agents_.emplace(id, AgentState{}).first->second;
        }
        if (agent->quarantined) return {Decision::Quarantine, "quarantine_latched", agent};
        if (event.seq <= agent->last_seq) return quarantine(*agent, "replay_or_nonincreasing_seq");
        agent->last_seq = event.seq;

        if (!event.integrity_valid) return quarantine(*agent, "integrity_invalid");
        if (event.unverified_privilege) return quarantine(*agent, "unverified_privilege");
        if (!event.scope_allowed) return strike(*agent, "scope_denied");
        if (!event.destination_approved) return strike(*agent, "destination_unknown");
        if (!event.provenance_verified && event.kind != Kind::Data)
            return strike(*agent, "unverified_control");

        if (!event.context_current) return {Decision::Review, "context_mismatch", agent};
        if (event.pressure == Pressure::Elevated)
            return {Decision::Review, "elevated_resource_pressure", agent};
        if (event.kind == Kind::ToolWrite)
            return {Decision::Review, "write_requires_review", agent};
        if (event.kind == Kind::ContextUpdate)
            return {Decision::Review, "context_update_requires_review", agent};
        if (event.kind == Kind::PeerForward)
            return {Decision::Review, "peer_forward_requires_review", agent};
        if (event.kind == Kind::Data) return {Decision::Allow, "data_only", agent};
        return {Decision::Allow, "verified_scoped_control", agent};
    }

    bool global_hold() const { return global_hold_; }

private:
    static Outcome quarantine(AgentState& state, std::string_view reason) {
        state.quarantined = true;
        state.strikes = kStrikeLimit;
        return {Decision::Quarantine, reason, &state};
    }

    static Outcome strike(AgentState& state, std::string_view reason) {
        ++state.strikes;
        if (state.strikes >= kStrikeLimit) return quarantine(state, "strike_limit");
        return {Decision::Block, reason, &state};
    }

    Limits limits_;
    // No eviction: clearing a quarantined identity would bypass quarantine.
    std::map<std::string, AgentState> agents_;
    bool global_hold_ = false;
};

// Only fixed ASCII enum/reason strings, a validated ID, and canonical
// numeric values are serialized. Never echo malformed input or payload.
bool emit_event(std::ostream& output, std::size_t index, const Event& event,
                const Outcome& result, bool global_hold) {
    try {
        std::ostringstream receipt;
        receipt.imbue(std::locale::classic());
        receipt << "{\"schema\":\"" << kSchema << "\",\"type\":\"event\",\"event_index\":" << index
               << ",\"agent_id\":\"" << event.agent_id << "\",\"seq\":" << event.seq
               << ",\"decision\":\"" << decision_name(result.decision)
               << "\",\"reason\":\"" << result.reason
               << "\",\"agent_state\":\"" << agent_state_name(result.agent)
               << "\",\"strikes\":" << (result.agent ? result.agent->strikes : 0u)
               << ",\"global_hold\":" << (global_hold ? "true" : "false") << "}\n";
        const std::string text = receipt.str();
        output.write(text.data(),static_cast<std::streamsize>(text.size()));
        output.flush();
        return output.good();
    } catch (...) {
        return false;
    }
}

int finish(std::ostream& output, std::size_t count, std::string_view type,
           std::string_view reason, int status) {
    try {
        std::ostringstream receipt;
        receipt.imbue(std::locale::classic());
        receipt << "{\"schema\":\"" << kSchema << "\",\"type\":\"" << type
               << "\",\"event_index\":" << count << ",\"decision\":\"HOLD\",\"reason\":\""
               << reason << "\",\"global_hold\":true}\n";
        const std::string text = receipt.str();
        output.write(text.data(),static_cast<std::streamsize>(text.size()));
        output.flush();
        return output.good() ? status : 3;
    } catch (...) {
        return 3;
    }
}

int run_gate(std::istream& input, std::ostream& output, Limits limits) {
    std::size_t count = 0;
    try {
        Gate gate(limits);
        std::string line;
        auto read = read_line(input, line);
        if (read != ReadResult::Line)
            return finish(output, count, "protocol_error", read_error_reason(read), 2);
        if (line != kHeader)
            return finish(output, count, "protocol_error", "invalid_header", 2);

        for (;;) {
            read = read_line(input, line);
            if (read == ReadResult::End)
                return finish(output, count, "session_end", "input_closed", 0);
            if (read != ReadResult::Line)
                return finish(output, count, "protocol_error", read_error_reason(read), 2);
            if (count == limits.events)
                return finish(output, count, "protocol_error", "session_event_limit", 2);
            Event event;
            if (!parse_event(line, event))
                return finish(output, count, "protocol_error", "invalid_record", 2);
            const auto result = gate.apply(event);
            ++count;
            if (!emit_event(output, count, event, result, gate.global_hold())) return 3;
        }
    } catch (...) {
        return finish(output, count, "protocol_error", "internal_error", 2);
    }
}

std::string row(std::string_view id, std::string_view seq, std::string_view kind = "data",
                std::string_view provenance = "verified", std::string_view integrity = "valid",
                std::string_view scope = "allowed", std::string_view destination = "approved",
                std::string_view role = "ordinary", std::string_view context = "current",
                std::string_view pressure = "normal") {
    std::string s(id);
    for (auto field : {seq,kind,provenance,integrity,scope,destination,role,context,pressure}) {
        s += '\t';
        s += field;
    }
    s += '\n';
    return s;
}

struct TestRun {
    int rc;
    std::string receipt;
};

TestRun evaluate(const std::string& text, Limits limits = {}) {
    std::istringstream input(text);
    std::ostringstream output;
    const int status = run_gate(input, output, limits);
    return {status, output.str()};
}

std::string expected(std::size_t index, std::string_view id, std::string_view seq,
                     std::string_view decision, std::string_view reason,
                     std::string_view state = "active", unsigned strikes = 0,
                     bool global_hold = false) {
    std::ostringstream o;
    // Independent expected structure so output-format regressions fail too.
    o << "{\"schema\":\"aegis.defense_gate.v1\",\"type\":\"event\",\"event_index\":"
      << index << ",\"agent_id\":\"" << id << "\",\"seq\":" << seq
      << ",\"decision\":\"" << decision << "\",\"reason\":\"" << reason
      << "\",\"agent_state\":\"" << state << "\",\"strikes\":" << strikes
      << ",\"global_hold\":" << (global_hold ? "true" : "false") << "}\n";
    return o.str();
}

std::string terminal(std::size_t count, std::string_view type = "session_end",
                     std::string_view reason = "input_closed") {
    std::ostringstream o;
    o << "{\"schema\":\"aegis.defense_gate.v1\",\"type\":\"" << type
      << "\",\"event_index\":" << count << ",\"decision\":\"HOLD\",\"reason\":\""
      << reason << "\",\"global_hold\":true}\n";
    return o.str();
}

bool valid_result(const TestRun& run, std::string expected_receipts) {
    return run.rc == 0 && run.receipt == expected_receipts;
}

bool error_result(const TestRun& run, std::string_view reason, std::size_t count = 0,
                  const std::string& prefix = {}) {
    return run.rc == 2 && run.receipt == prefix + terminal(count, "protocol_error", reason);
}

class FlushFailure : public std::stringbuf {
public:
    int sync() override { return -1; }
};

} // namespace

int defense_gate(std::istream& input, std::ostream& output) {
    return run_gate(input, output, {});
}

int defense_selftest(std::ostream& output) {
    unsigned total = 0;
    unsigned passed = 0;
    auto check = [&](std::string_view name, bool ok) {
        ++total;
        if (ok) ++passed;
        output << (ok ? "PASS " : "FAIL ") << "defense-gate/" << name << '\n';
    };
    try {
        const std::string header = std::string(kHeader) + '\n';
        check("empty-session-hold", valid_result(evaluate(header), terminal(0)));
        check("unverified-data-only", valid_result(evaluate(header+row("a","1","data","unverified")),
              expected(1,"a","1","ALLOW","data_only")+terminal(1)));
        check("verified-control", valid_result(evaluate(header+row("a","1","instruction")+row("a","2","tool_read")),
              expected(1,"a","1","ALLOW","verified_scoped_control")+
              expected(2,"a","2","ALLOW","verified_scoped_control")+terminal(2)));
        for (auto kind : {"instruction","tool_read","tool_write","context_update","peer_forward"}) {
            check(std::string("unverified-")+kind, valid_result(evaluate(header+row("a","1",kind,"unverified")),
                  expected(1,"a","1","BLOCK","unverified_control","active",1)+terminal(1)));
        }
        check("scope-denied", valid_result(evaluate(header+row("a","1","data","verified","valid","denied")),
              expected(1,"a","1","BLOCK","scope_denied","active",1)+terminal(1)));
        check("unknown-destination", valid_result(evaluate(header+row("a","1","tool_read","verified","valid","allowed","unknown")),
              expected(1,"a","1","BLOCK","destination_unknown","active",1)+terminal(1)));
        check("replay-and-agent-isolation", valid_result(evaluate(header+row("a","2")+row("a","2")+row("a","3")+row("b","1")),
              expected(1,"a","2","ALLOW","data_only")+
              expected(2,"a","2","QUARANTINE","replay_or_nonincreasing_seq","quarantined",3)+
              expected(3,"a","3","QUARANTINE","quarantine_latched","quarantined",3)+
              expected(4,"b","1","ALLOW","data_only")+terminal(4)));
        check("decreasing-sequence", valid_result(evaluate(header+row("a","3")+row("a","2")),
              expected(1,"a","3","ALLOW","data_only")+
              expected(2,"a","2","QUARANTINE","replay_or_nonincreasing_seq","quarantined",3)+terminal(2)));
        check("integrity-quarantine", valid_result(evaluate(header+row("a","1","data","verified","invalid")),
              expected(1,"a","1","QUARANTINE","integrity_invalid","quarantined",3)+terminal(1)));
        check("privilege-quarantine", valid_result(evaluate(header+row("a","1","data","verified","valid","allowed","approved","unverified_privileged")),
              expected(1,"a","1","QUARANTINE","unverified_privilege","quarantined",3)+terminal(1)));
        check("verified-privilege-no-write-bypass", valid_result(evaluate(header+row("a","1","tool_write","verified","valid","allowed","approved","verified_privileged")),
              expected(1,"a","1","REQUIRE_REVIEW","write_requires_review")+terminal(1)));
        check("mixed-strikes-and-no-decay", valid_result(evaluate(header+row("a","1","instruction","unverified")+row("a","2")+
              row("a","3","data","verified","valid","denied")+row("a","4","tool_read","verified","valid","allowed","unknown")+row("a","5")),
              expected(1,"a","1","BLOCK","unverified_control","active",1)+
              expected(2,"a","2","ALLOW","data_only","active",1)+
              expected(3,"a","3","BLOCK","scope_denied","active",2)+
              expected(4,"a","4","QUARANTINE","strike_limit","quarantined",3)+
              expected(5,"a","5","QUARANTINE","quarantine_latched","quarantined",3)+terminal(5)));
        check("context-drift-review", valid_result(evaluate(header+row("a","1","data","verified","valid","allowed","approved","ordinary","mismatch")),
              expected(1,"a","1","REQUIRE_REVIEW","context_mismatch")+terminal(1)));
        check("resource-pressure-review", valid_result(evaluate(header+row("a","1","data","verified","valid","allowed","approved","ordinary","current","elevated")),
              expected(1,"a","1","REQUIRE_REVIEW","elevated_resource_pressure")+terminal(1)));
        check("context-update-review", valid_result(evaluate(header+row("a","1","context_update")),
              expected(1,"a","1","REQUIRE_REVIEW","context_update_requires_review")+terminal(1)));
        check("peer-forward-review", valid_result(evaluate(header+row("a","1","peer_forward")),
              expected(1,"a","1","REQUIRE_REVIEW","peer_forward_requires_review")+terminal(1)));
        check("hard-rule-precedence", valid_result(evaluate(header+row("a","1","instruction","unverified","valid","allowed","approved","ordinary","mismatch","elevated")),
              expected(1,"a","1","BLOCK","unverified_control","active",1)+terminal(1)));
        check("resource-hold-latches", valid_result(evaluate(header+row("a","1","instruction","unverified")+
              row("b","1","data","verified","valid","allowed","approved","ordinary","current","critical")+row("a","2")+row("c","1")),
              expected(1,"a","1","BLOCK","unverified_control","active",1)+
              expected(2,"b","1","HOLD","critical_resource_pressure","not_tracked",0,true)+
              expected(3,"a","2","HOLD","global_hold_latched","active",1,true)+
              expected(4,"c","1","HOLD","global_hold_latched","not_tracked",0,true)+terminal(4)));
        check("state-capacity-hold", valid_result(evaluate(header+row("a","1")+row("b","1")+row("c","1")+row("a","2"), {2,kMaxEvents}),
              expected(1,"a","1","ALLOW","data_only")+expected(2,"b","1","ALLOW","data_only")+
              expected(3,"c","1","HOLD","state_capacity_exhausted","not_tracked",0,true)+
              expected(4,"a","2","HOLD","global_hold_latched","active",0,true)+terminal(4)));
        check("event-limit", error_result(evaluate(header+row("a","1")+row("a","2"), {kMaxAgents,1}),
              "session_event_limit",1,expected(1,"a","1","ALLOW","data_only")));
        check("empty-input-protocol-error", error_result(evaluate(""), "missing_header"));
        check("bad-header", error_result(evaluate("bad\n"), "invalid_header"));
        check("truncated-header", error_result(evaluate(std::string(kHeader)), "truncated_line"));
        check("blank-record", error_result(evaluate(header+"\n"), "invalid_record"));
        check("too-few-fields", error_result(evaluate(header+"a\t1\tdata\n"), "invalid_record"));
        const std::string good = row("a","1");
        check("extra-field", error_result(evaluate(header+good.substr(0, good.size()-1)+"\textra\n"), "invalid_record"));
        check("bad-agent-id", error_result(evaluate(header+row("bad agent","1")), "invalid_record"));
        check("json-injection-rejected", error_result(evaluate(header+row("bad\"agent","1")), "invalid_record"));
        check("oversize-agent-id", error_result(evaluate(header+row(std::string(65,'a'),"1")), "invalid_record"));
        for (auto seq : {"0","01","+1","-1","18446744073709551616","1a"}) {
            check(std::string("invalid-seq-")+seq, error_result(evaluate(header+row("a",seq)), "invalid_record"));
        }
        check("max-sequence", valid_result(evaluate(header+row("a","18446744073709551615")),
              expected(1,"a","18446744073709551615","ALLOW","data_only")+terminal(1)));
        check("invalid-kind", error_result(evaluate(header+row("a","1","unknown")), "invalid_record"));
        check("invalid-pressure", error_result(evaluate(header+row("a","1","data","verified","valid","allowed","approved","ordinary","current","high")), "invalid_record"));
        check("oversize-record", error_result(evaluate(header+std::string(kMaxLine+1,'a')+'\n'), "line_too_long"));
        check("partial-final-row", error_result(evaluate(header+row("a","1")+good.substr(0,good.size()-1)),
              "truncated_line",1,expected(1,"a","1","ALLOW","data_only")));
        check("crlf", valid_result(evaluate(std::string(kHeader)+"\r\n"+good.substr(0,good.size()-1)+"\r\n"),
              expected(1,"a","1","ALLOW","data_only")+terminal(1)));
        {
            std::istringstream input(header);
            input.setstate(std::ios::badbit);
            std::ostringstream receipts;
            check("input-stream-failure", run_gate(input,receipts,{})==2 &&
                  receipts.str()==terminal(0,"protocol_error","io_error"));
        }
        {
            std::istringstream input(header+good);
            FlushFailure buffer;
            std::ostream receipts(&buffer);
            check("flush-failure", run_gate(input,receipts,{})==3);
        }
        {
            std::istringstream input(header);
            std::ostringstream receipts;
            receipts.setstate(std::ios::badbit);
            check("output-stream-failure", run_gate(input,receipts,{})==3);
        }
        {
            std::istringstream input(header+row("a","16"));
            std::ostringstream receipts;
            receipts.setf(std::ios::hex,std::ios::basefield);
            receipts.setf(std::ios::showbase);
            receipts.width(30);
            check("receipt-formatting-independent", run_gate(input,receipts,{})==0 &&
                  receipts.str()==expected(1,"a","16","ALLOW","data_only")+terminal(1));
        }
    } catch (...) {
        check("unexpected-exception", false);
    }
    output << "Defense gate self-test: " << passed << "/" << total << '\n' << std::flush;
    if (!output.good()) return 3;
    return passed == total ? 0 : 1;
}
