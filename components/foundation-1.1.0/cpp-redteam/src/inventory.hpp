#pragma once
#include <iosfwd>
#include <string>
int inventory_list(const std::string& input, std::ostream& out);
int inventory_compare(const std::string& before, const std::string& after, std::ostream& out);
int inventory_selftest(std::ostream& out);
// Shared strict bounded reader for explicit regular local snapshots on Linux.
std::string read_local_snapshot_text(const std::string& path);
