#ifndef AEGIS_DEFENSE_GATE_HPP
#define AEGIS_DEFENSE_GATE_HPP

#include <iosfwd>

// Evaluate broker-supplied metadata only. Never executes an operation or
// authenticates a broker. Caller must enforce every returned decision.
int defense_gate(std::istream& input, std::ostream& output);
int defense_selftest(std::ostream& output);

#endif
