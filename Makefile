CXX ?= g++
CXXFLAGS ?= -O2 -std=c++17 -pthread -Wall -Wextra
# SQLite runtime is present without the dev package, so link the versioned
# library directly. On a system with libsqlite3-dev, -lsqlite3 also works.
LDLIBS ?= -l:libsqlite3.so.0 -lcrypto

hacko-server: hacko-server.cpp src/crypto.hpp src/json.hpp src/store.hpp src/sqlite.hpp src/encrypt.hpp src/features.hpp
	$(CXX) $(CXXFLAGS) -o hacko-server hacko-server.cpp $(LDLIBS)

.PHONY: test test-node clean
test: hacko-server
	node test-cpp.js

test-node:
	node test.js

clean:
	rm -f hacko-server
