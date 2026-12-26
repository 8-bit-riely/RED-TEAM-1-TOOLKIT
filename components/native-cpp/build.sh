#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
mkdir -p bin
g++ -std=c++20 -O2 -Wall -Wextra -Wconversion -Wshadow -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wl,-z,relro,-z,now src/aegis_audit.cpp -lcrypto -o bin/aegis-audit
