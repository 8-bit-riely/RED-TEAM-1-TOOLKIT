#include "mutation.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <iomanip>
#include <limits>
#include <locale>
#include <map>
#include <ostream>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <vector>

#if defined(__linux__)
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {
constexpr std::size_t max_snapshot_bytes = 1024 * 1024;
constexpr std::size_t max_records = 10000;
constexpr std::size_t max_id_bytes = 128;
constexpr std::size_t max_category_bytes = 48;
constexpr std::size_t max_line_bytes = 256;

class Rejected : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct Record {
    std::string digest;
    std::string category;
};
using Snapshot = std::map<std::string, Record>;

bool is_ascii_identifier(std::string_view text, std::size_t max_length) {
    if (text.empty() || text.size() > max_length)
        return false;
    for (const char c : text) {
        const bool alphanumeric = (c >= 'a' && c <= 'z') ||
            (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!alphanumeric && c != '_' && c != '-' && c != '.' && c != ':' && c != '/')
            return false;
    }
    return true;
}

std::vector<std::string_view> split_tabs(std::string_view line, std::size_t max_fields = 3) {
    std::vector<std::string_view> fields;
    for (;;) {
        if (fields.size() == max_fields)
            throw Rejected("too many fields");
        const auto tab = line.find('\t');
        fields.emplace_back(line.substr(0, tab));
        if (tab == std::string_view::npos)
            return fields;
        line.remove_prefix(tab + 1);
    }
}

std::string normalized_digest(std::string_view text) {
    if (text.size() != 64)
        throw Rejected("SHA-256 digest must have exactly 64 hexadecimal characters");
    std::string result;
    result.reserve(64);
    for (const char c : text) {
        if (c >= '0' && c <= '9')
            result += c;
        else if (c >= 'a' && c <= 'f')
            result += c;
        else if (c >= 'A' && c <= 'F')
            result += static_cast<char>(c - 'A' + 'a');
        else
            throw Rejected("SHA-256 digest contains non-hexadecimal characters");
    }
    return result;
}

Snapshot parse_snapshot(std::string_view data) {
    if (data.size() > max_snapshot_bytes)
        throw Rejected("snapshot exceeds byte limit");
    Snapshot result;
    bool first = true;
    bool has_category = false;
    std::size_t line_number = 0;
    while (!data.empty()) {
        ++line_number;
        auto end = data.find('\n');
        auto line = data.substr(0, end);
        if (end == std::string_view::npos)
            data = {};
        else
            data.remove_prefix(end + 1);
        // Accept CRLF as well as LF, and reject any other CR below.
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        if (line.size() > max_line_bytes)
            throw Rejected("line exceeds byte limit");
        if (first) {
            first = false;
            if (line == "id\tsha256\tcategory")
                has_category = true;
            else if (line != "id\tsha256")
                throw Rejected("expected exact id/sha256[/category] TSV header");
            continue;
        }
        try {
            if (result.size() >= max_records)
                throw Rejected("too many records");
            auto fields = split_tabs(line);
            if (fields.size() != (has_category ? 3U : 2U))
                throw Rejected("wrong number of fields");
            if (!is_ascii_identifier(fields[0], max_id_bytes))
                throw Rejected("invalid object ID");
            std::string category;
            if (has_category) {
                if (!is_ascii_identifier(fields[2], max_category_bytes))
                    throw Rejected("invalid category");
                category = fields[2];
            }
            const auto digest = normalized_digest(fields[1]);
            if (!result.emplace(std::string(fields[0]), Record{digest, category}).second)
                throw Rejected("duplicate object ID");
        } catch (const Rejected& ex) {
            throw Rejected("line " + std::to_string(line_number) + ": " + ex.what());
        }
    }
    if (first)
        throw Rejected("empty snapshot");
    return result;
}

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

std::string read_snapshot_file(const std::string& path) {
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
    if (before.st_size < 0 || static_cast<unsigned long long>(before.st_size) > max_snapshot_bytes)
        throw Rejected("snapshot exceeds byte limit");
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
        if (data.size() + static_cast<std::size_t>(n) > max_snapshot_bytes)
            throw Rejected("snapshot exceeds byte limit");
        data.append(chunk, static_cast<std::size_t>(n));
    }
    if (::fstat(file.get(), &after) != 0 || !same_stat(before, after) ||
        data.size() != static_cast<std::size_t>(before.st_size))
        throw Rejected("input changed while being read");
    return data;
}
#else
std::string read_snapshot_file(const std::string&) {
    throw Rejected("safe descriptor-relative snapshot reads are currently supported only on Linux");
}
#endif

struct Diff {
    std::size_t added = 0, removed = 0, changed = 0, unchanged = 0;
    std::size_t digest_changes = 0, category_changes = 0;
    std::vector<std::string> events;
};

// These values are ASCII identifiers or fixed schema labels, so JSON quoting
// is safe without general-purpose escaping.
void record_json(std::ostream& out, const Record& record) {
    out << "{\"sha256\":\"" << record.digest << "\",\"category\":";
    if (record.category.empty())
        out << "null}";
    else
        out << '"' << record.category << "\"}";
}

Diff compare(const Snapshot& before, const Snapshot& after) {
    Diff diff;
    auto a = before.begin();
    auto b = after.begin();
    while (a != before.end() || b != after.end()) {
        std::ostringstream event;
        if (b == after.end() || (a != before.end() && a->first < b->first)) {
            ++diff.removed;
            event << "{\"id\":\"" << a->first << "\",\"kind\":\"removed\",\"before\":";
            record_json(event, a->second);
            event << '}';
            ++a;
        } else if (a == before.end() || b->first < a->first) {
            ++diff.added;
            event << "{\"id\":\"" << b->first << "\",\"kind\":\"added\",\"after\":";
            record_json(event, b->second);
            event << '}';
            ++b;
        } else {
            const bool digest_changed = a->second.digest != b->second.digest;
            const bool category_changed = a->second.category != b->second.category;
            if (!digest_changed && !category_changed) {
                ++diff.unchanged;
                ++a; ++b;
                continue;
            }
            ++diff.changed;
            diff.digest_changes += digest_changed ? 1 : 0;
            diff.category_changes += category_changed ? 1 : 0;
            event << "{\"id\":\"" << a->first << "\",\"kind\":\"changed\",\"digest_changed\":"
                  << (digest_changed ? "true" : "false") << ",\"category_changed\":"
                  << (category_changed ? "true" : "false") << ",\"before\":";
            record_json(event, a->second);
            event << ",\"after\":";
            record_json(event, b->second);
            event << '}';
            ++a; ++b;
        }
        diff.events.emplace_back(event.str());
    }
    return diff;
}

void report(const Snapshot& before, const Snapshot& after, std::ostream& out) {
    const auto diff = compare(before, after);
    std::ostringstream result;
    result.imbue(std::locale::classic());
    result << "{\"schema\":\"jim.aegis.mutation/1\",\"status\":\"ok\","
        << "\"source\":\"caller-provided-snapshots\",\"before_records\":" << before.size()
        << ",\"after_records\":" << after.size() << ",\"added\":" << diff.added
        << ",\"removed\":" << diff.removed << ",\"changed\":" << diff.changed
        << ",\"unchanged\":" << diff.unchanged << ",\"digest_changes\":" << diff.digest_changes
        << ",\"category_changes\":" << diff.category_changes << ",\"events\":[";
    for (std::size_t i = 0; i < diff.events.size(); ++i) {
        if (i != 0) result << ',';
        result << diff.events[i];
    }
    result << "]}\n";
    out << result.str();
}

// Numeric telemetry is caller-provided; this module only measures paired
// feature vectors, without invoking or interpreting any model.
constexpr std::size_t max_dimensions = 64;
constexpr std::size_t max_feature_literal = 32;
constexpr std::size_t max_representation_line_bytes = max_id_bytes + max_dimensions * (max_feature_literal + 1);

struct Representation {
    std::size_t dimensions = 0;
    std::map<std::string, std::vector<double>> rows;
};

double parse_feature(std::string_view field) {
    if (field.empty() || field.size() > max_feature_literal)
        throw Rejected("invalid feature literal length");
    // Numeric parsing is locale-independent and must consume the entire field.
    // Reject NaN, infinity, whitespace, hex, excessive values, and overflow.
    for (char c : field) {
        if ((c < '0' || c > '9') && c != '-' && c != '+' &&
            c != '.' && c != 'e' && c != 'E')
            throw Rejected("feature must be a finite decimal");
    }
    if (field.front() == '+')
        throw Rejected("leading plus in feature is not supported");
    double value = 0;
    const auto parsed = std::from_chars(field.data(), field.data() + field.size(), value,
                                        std::chars_format::general);
    if (parsed.ec != std::errc{} || parsed.ptr != field.data() + field.size() ||
        !std::isfinite(value) || std::abs(value) > 1e100)
        throw Rejected("feature outside accepted finite decimal range");
    return value == 0 ? 0 : value;
}

Representation parse_representation(std::string_view data) {
    if (data.empty())
        throw Rejected("empty representation snapshot");
    if (data.size() > max_snapshot_bytes)
        throw Rejected("snapshot exceeds byte limit");
    Representation result;
    std::size_t line_number = 0;
    while (!data.empty()) {
        ++line_number;
        const auto end = data.find('\n');
        auto line = data.substr(0, end);
        if (end == std::string_view::npos)
            data = {};
        else
            data.remove_prefix(end + 1);
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        try {
            if (line.size() > max_representation_line_bytes)
                throw Rejected("line exceeds byte limit");
            const auto fields = split_tabs(line, max_dimensions + 1);
            if (line_number == 1) {
                if (fields.size() < 2 || fields[0] != "id")
                    throw Rejected("expected id/f0/... TSV header");
                result.dimensions = fields.size() - 1;
                for (std::size_t i = 0; i < result.dimensions; ++i) {
                    if (fields[i + 1] != "f" + std::to_string(i))
                        throw Rejected("feature columns must be consecutive beginning with f0");
                }
            } else {
                if (result.rows.size() >= max_records)
                    throw Rejected("too many records");
                if (fields.size() != result.dimensions + 1)
                    throw Rejected("wrong number of fields");
                if (!is_ascii_identifier(fields[0], max_id_bytes))
                    throw Rejected("invalid object ID");
                std::vector<double> features;
                features.reserve(result.dimensions);
                for (std::size_t i = 1; i < fields.size(); ++i)
                    features.emplace_back(parse_feature(fields[i]));
                if (!result.rows.emplace(std::string(fields[0]), std::move(features)).second)
                    throw Rejected("duplicate object ID");
            }
        } catch (const Rejected& ex) {
            throw Rejected("line " + std::to_string(line_number) + ": " + ex.what());
        }
    }
    return result;
}

Representation load_representation(const std::string& path, const char* label) {
    try {
        return parse_representation(read_snapshot_file(path));
    } catch (const Rejected& ex) {
        throw Rejected(std::string(label) + ": " + ex.what());
    }
}

struct VectorMetrics {
    long double before_norm = 0, after_norm = 0, norm_delta = 0, cosine = 0;
    bool cosine_defined = false;
};

VectorMetrics measure_pair(const std::vector<double>& before, const std::vector<double>& after) {
    if (before.size() != after.size())
        throw Rejected("feature dimensions differ");
    VectorMetrics m;
    for (std::size_t i = 0; i < before.size(); ++i) {
        m.before_norm = std::hypot(m.before_norm, static_cast<long double>(before[i]));
        m.after_norm = std::hypot(m.after_norm, static_cast<long double>(after[i]));
    }
    m.norm_delta = m.after_norm - m.before_norm;
    if (m.before_norm != 0 && m.after_norm != 0) {
        for (std::size_t i = 0; i < before.size(); ++i)
            m.cosine += (static_cast<long double>(before[i]) / m.before_norm) *
                        (static_cast<long double>(after[i]) / m.after_norm);
        m.cosine = std::clamp(m.cosine, -1.0L, 1.0L);
        m.cosine_defined = true;
    }
    return m;
}

void representation_report(const Representation& before, const Representation& after, std::ostream& out) {
    if (before.dimensions != after.dimensions)
        throw Rejected("feature dimensions differ");
    std::size_t added = 0, removed = 0, paired = 0, undefined = 0;
    std::ostringstream events;
    events.imbue(std::locale::classic());
    events << std::setprecision(std::numeric_limits<long double>::max_digits10);
    auto a = before.rows.begin();
    auto b = after.rows.begin();
    bool first = true;
    while (a != before.rows.end() || b != after.rows.end()) {
        if (!first)
            events << ',';
        first = false;
        if (b == after.rows.end() || (a != before.rows.end() && a->first < b->first)) {
            ++removed;
            events << "{\"id\":\"" << a->first << "\",\"kind\":\"missing\"}";
            ++a;
        } else if (a == before.rows.end() || b->first < a->first) {
            ++added;
            events << "{\"id\":\"" << b->first << "\",\"kind\":\"new\"}";
            ++b;
        } else {
            ++paired;
            const auto metrics = measure_pair(a->second, b->second);
            events << "{\"id\":\"" << a->first << "\",\"kind\":\"paired\",\"cosine\":";
            if (metrics.cosine_defined)
                events << metrics.cosine;
            else {
                ++undefined;
                events << "null";
            }
            events << ",\"before_norm\":" << metrics.before_norm << ",\"after_norm\":" << metrics.after_norm
                   << ",\"norm_delta\":" << metrics.norm_delta << '}';
            ++a; ++b;
        }
    }
    std::ostringstream result;
    result.imbue(std::locale::classic());
    result << "{\"schema\":\"jim.aegis.representation/1\",\"status\":\"ok\","
           << "\"source\":\"caller-provided-feature-snapshots\",\"dimensions\":" << before.dimensions
           << ",\"before_records\":" << before.rows.size() << ",\"after_records\":" << after.rows.size()
           << ",\"new\":" << added << ",\"missing\":" << removed << ",\"paired\":" << paired
           << ",\"undefined_cosine\":" << undefined << ",\"events\":[" << events.str() << "]}\n";
    out << result.str();
}

Snapshot load(const std::string& path, const char* label) {
    try {
        return parse_snapshot(read_snapshot_file(path));
    } catch (const Rejected& ex) {
        throw Rejected(std::string(label) + ": " + ex.what());
    }
}
int failure_receipt(std::ostream& out, const char* schema, const char* status,
                    const char* error, int code) noexcept {
    try {
        if (!out.good())
            return 3;
        // Controlled labels and parser error messages contain no JSON-special characters.
        std::ostringstream result;
        result << "{\"schema\":\"" << schema << "\",\"status\":\"" << status
               << "\",\"error\":\"" << error << "\"}\n";
        out << result.str();
        return out.good() ? code : 3;
    } catch (const std::exception&) {
        return 3;
    }
}
} // namespace

int mutation_compare(const std::string& before, const std::string& after, std::ostream& out) {
    try {
        if (!out.good())
            return 3;
        const auto left = load(before, "before");
        const auto right = load(after, "after");
        report(left, right, out);
        return out.good() ? 0 : 3;
    } catch (const Rejected& ex) {
        return failure_receipt(out, "jim.aegis.mutation/1", "rejected", ex.what(), 2);
    } catch (const std::exception&) {
        return failure_receipt(out, "jim.aegis.mutation/1", "internal-error", "internal error", 3);
    }
}

int representation_compare(const std::string& before, const std::string& after, std::ostream& out) {
    try {
        if (!out.good())
            return 3;
        auto left = load_representation(before, "before");
        auto right = load_representation(after, "after");
        representation_report(left, right, out);
        return out.good() ? 0 : 3;
    } catch (const Rejected& ex) {
        return failure_receipt(out, "jim.aegis.representation/1", "rejected", ex.what(), 2);
    } catch (const std::exception&) {
        return failure_receipt(out, "jim.aegis.representation/1", "internal-error", "internal error", 3);
    }
}

int mutation_selftest(std::ostream& out) {
    std::size_t passed = 0, failed = 0;
    const auto check = [&](bool yes, const char* name) {
        if (yes) ++passed;
        else { ++failed; out << "mutation FAIL " << name << '\n'; }
    };
    const auto rejected = [](const std::string& sample) {
        try { (void)parse_snapshot(sample); }
        catch (const Rejected&) { return true; }
        return false;
    };
    try {
        const std::string a(64, 'a'), b(64, 'b'), A(64, 'A');
        const std::string header = "id\tsha256\tcategory\n";
        const auto left = parse_snapshot(header + "added-no\t" + a + "\tmodel\n" +
            "changed\t" + a + "\tmodel\n" + "same\t" + A + "\tpolicy\n" +
            "category\t" + a + "\tmodel");
        const auto right = parse_snapshot(header + "added-yes\t" + b + "\tmodel\r\n" +
            "changed\t" + b + "\tpolicy\n" + "same\t" + a + "\tpolicy\n" +
            "category\t" + a + "\tpolicy\n");
        const auto d = compare(left, right);
        check(d.added == 1 && d.removed == 1 && d.changed == 2 && d.unchanged == 1,
              "all event categories");
        check(d.digest_changes == 1 && d.category_changes == 2, "independent drift counters");
        check(d.events.size() == 4 && d.events.front().find("added-no") != std::string::npos &&
              d.events.back().find("changed") != std::string::npos, "deterministic event ordering");
        std::ostringstream one, two;
        report(left, right, one);
        report(left, right, two);
        check(one.str() == two.str(), "deterministic receipt");
        check(parse_snapshot("id\tsha256\r\nfoo\t" + A + "\r\n").at("foo").digest == a,
              "CRLF and digest normalisation");
        check(parse_snapshot("id\tsha256\n").empty(), "valid empty snapshot");
        check(rejected("") && rejected("bad\tsha256\n"), "missing and bad header");
        check(rejected("id\tsha256\nfoo\t" + a + "\nfoo\t" + b + "\n"), "duplicate IDs");
        check(rejected("id\tsha256\nfoo\tbad\n") &&
              rejected("id\tsha256\nfoo\t" + std::string(64, 'z')), "invalid digest");
        check(rejected(header + "foo\t" + a + "\t\n") &&
              rejected(header + "foo\t" + a + "\tmodel\textra\n"), "invalid field count/category");
        check(rejected("id\tsha256\nfoo bar\t" + a) &&
              rejected("id\tsha256\nfoo\"bar\t" + a), "invalid ID characters");
        check(rejected("id\tsha256\n" + std::string(129, 'x') + "\t" + a) &&
              rejected(header + "x\t" + a + "\t" + std::string(49, 'x')), "field limits");
        check(rejected(std::string(max_snapshot_bytes + 1, 'x')), "byte limit");
        std::string excessive = "id\tsha256\n";
        for (std::size_t i = 0; i <= max_records; ++i)
            excessive += "id" + std::to_string(i) + "\t" + a + "\n";
        check(rejected(excessive), "row limit");
        check(rejected("id\tsha256\n\n"), "empty row rejected");
        const auto rep_rejected = [](const std::string& text) {
            try { (void)parse_representation(text); }
            catch (const Rejected&) { return true; }
            return false;
        };
        const auto rep_left = parse_representation("id\tf0\tf1\nalpha\t3\t4\nmissing\t1\t2\nzero\t0\t0\n");
        const auto rep_right = parse_representation("id\tf0\tf1\r\nalpha\t6\t8\r\nnew\t1\t2\r\nzero\t1\t0");
        std::ostringstream rep_one, rep_two;
        representation_report(rep_left, rep_right, rep_one);
        representation_report(rep_left, rep_right, rep_two);
        const auto rep_json = rep_one.str();
        check(rep_json == rep_two.str() && rep_json.find("\"new\":1,\"missing\":1,\"paired\":2,\"undefined_cosine\":1") != std::string::npos,
              "representation deterministic and missing/new totals");
        const auto same_direction = measure_pair({3,4}, {6,8});
        check(same_direction.cosine_defined && std::abs(same_direction.cosine - 1) < 1e-12L &&
              std::abs(same_direction.norm_delta - 5) < 1e-12L, "representation parallel vectors");
        const auto orthogonal = measure_pair({1,0}, {0,1});
        const auto opposite = measure_pair({1,0}, {-1,0});
        check(orthogonal.cosine_defined && orthogonal.cosine == 0 &&
              opposite.cosine_defined && opposite.cosine == -1, "representation orthogonal and antiparallel");
        check(!measure_pair({0,0}, {1,2}).cosine_defined, "representation zero norm undefined");
        const auto extreme = measure_pair({1e100, 1e-300}, {1e100, -1e-300});
        check(extreme.cosine_defined && std::isfinite(extreme.before_norm) && std::isfinite(extreme.cosine),
              "representation stable extreme magnitudes");
        check(parse_representation("id\tf0\nf\t-2.5e+3").rows.at("f")[0] == -2500,
              "representation decimal exponent");
        check(rep_rejected("id\tf1\nf\t1") && rep_rejected("id") &&
              rep_rejected("id\tf0\nf\t1\t2"), "representation shape");
        check(rep_rejected("id\tf0\nf\tNaN") && rep_rejected("id\tf0\nf\tInf") &&
              rep_rejected("id\tf0\nf\t1e101") && rep_rejected("id\tf0\nf\t1e-999") &&
              rep_rejected("id\tf0\nf\t1.2x") && rep_rejected("id\tf0\nf\t 1"),
              "representation invalid numeric values");
        check(rep_rejected("id\tf0\nf\t1\nf\t2"), "representation duplicate IDs");
        bool mismatch_rejected = false;
        try {
            std::ostringstream dummy;
            representation_report(rep_left, parse_representation("id\tf0\n"), dummy);
        } catch (const Rejected&) { mismatch_rejected = true; }
        check(mismatch_rejected, "representation dimensions must match");
        std::string overwide = "id";
        for (std::size_t i = 0; i <= max_dimensions; ++i)
            overwide += "\tf" + std::to_string(i);
        check(rep_rejected(overwide), "representation dimension bound");
        std::ostringstream failed_output;
        failed_output.setstate(std::ios::badbit);
        check(mutation_compare("unused", "unused", failed_output) == 3 &&
              representation_compare("unused", "unused", failed_output) == 3,
              "failed output rejected");
        check(path_components("./visible/snapshot.tsv").size() == 2, "visible explicit path");
        for (const auto* path : {"/", "../snapshot.tsv", ".secret", "visible/.secret",
                                  "visible/../other.tsv", "visible//snapshot.tsv"}) {
            bool denied = false;
            try { (void)path_components(path); }
            catch (const Rejected&) { denied = true; }
            check(denied, "unsafe path rejected");
        }
#if defined(__linux__)
        bool directory_denied = false;
        try { (void)read_snapshot_file("."); }
        catch (const Rejected&) { directory_denied = true; }
        check(directory_denied, "directory rejected");
#endif
    } catch (const std::exception&) {
        ++failed;
        out << "mutation FAIL unexpected exception\n";
    }
    out << "mutation selftest: " << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
