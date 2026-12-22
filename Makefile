CXX ?= g++
CXXFLAGS ?= -O2 -std=c++17 -pthread -Wall -Wextra

hacko-server: hacko-server.cpp src/crypto.hpp src/json.hpp src/store.hpp
	$(CXX) $(CXXFLAGS) -o hacko-server hacko-server.cpp

.PHONY: test test-node clean
test: hacko-server
	node test-cpp.js

test-node:
	node test.js

clean:
	rm -f hacko-server
