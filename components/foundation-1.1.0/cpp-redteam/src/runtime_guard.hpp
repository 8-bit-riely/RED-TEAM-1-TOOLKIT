#pragma once
#include <string>
// Returns false if supported-platform kernel restrictions cannot be installed.
bool install_runtime_guard(std::string& error);
const char* runtime_guard_mode();
