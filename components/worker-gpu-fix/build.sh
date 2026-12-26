#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
mkdir -p bin
g++ -std=c++20 -O2 -Wall -Wextra -Wconversion -Wshadow -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wl,-z,relro,-z,now src/guarded_worker.cpp src/runtime_guard.cpp -o bin/aegis-guarded-worker
g++ -std=c++20 -O2 -Wall -Wextra -Wconversion -Wshadow -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wl,-z,relro,-z,now src/gpu_telemetry.cpp -ldl -pthread -o bin/aegis-gpu-telemetry
