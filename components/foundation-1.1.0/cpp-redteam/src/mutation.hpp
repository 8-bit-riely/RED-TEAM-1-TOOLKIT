#ifndef JIM_AEGIS_MUTATION_HPP
#define JIM_AEGIS_MUTATION_HPP

#include <iosfwd>
#include <string>

// Analyzes two existing, explicitly supplied regular-file TSV snapshots.
// 0: successful comparison, 2: rejected input, 3: internal/output failure.
int mutation_compare(const std::string& before, const std::string& after, std::ostream& out);

// Compares paired caller-recorded features; no inference or model access.
int representation_compare(const std::string& before, const std::string& after, std::ostream& out);

// Runs deterministic, offline tests of snapshot parsing and comparison.
int mutation_selftest(std::ostream& out);

#endif
