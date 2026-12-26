CXX ?= c++
CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra -Wpedantic -Wconversion -Wshadow
LDFLAGS ?=
SOURCES = src/main.cpp src/inventory.cpp src/mutation.cpp src/ai_arena.cpp src/runtime_guard.cpp src/defense_gate.cpp
HEADERS = src/inventory.hpp src/mutation.hpp src/ai_arena.hpp src/runtime_guard.hpp src/defense_gate.hpp

.PHONY: all test clean
all: aegis-redteam

aegis-redteam: $(SOURCES) $(HEADERS)
	$(CXX) $(CXXFLAGS) $(SOURCES) $(LDFLAGS) -o $@

guard-test: tests/guard_test.cpp src/runtime_guard.cpp src/runtime_guard.hpp
	$(CXX) $(CXXFLAGS) tests/guard_test.cpp src/runtime_guard.cpp $(LDFLAGS) -o $@

test: aegis-redteam guard-test
	./aegis-redteam --approve-offline self-test
	./guard-test
	python3 tests/verify_cli.py ./aegis-redteam
	python3 -I -B blue/receipt_audit.py --self-test
	python3 -I -B purple/run_purple.py ./aegis-redteam
	python3 -I -B blue/verify_gate_receipts.py ./aegis-redteam

clean:
	rm -f aegis-redteam guard-test
