#pragma once
#include <iosfwd>
#include <string>

// Fixed, synthetic in-process guard-policy evaluation. No model or I/O adapter.
int ai_arena(std::ostream& out);
int ai_selftest(std::ostream& out);

// Review caller-supplied, recorded decision labels without invoking any model.
int ai_review(const std::string& file, std::ostream& out);
