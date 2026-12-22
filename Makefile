CXX ?= g++
CXXFLAGS ?= -O2 -std=c++17 -pthread -Wall -Wextra
# SQLite runtime is present without the dev package, so link the versioned
# library directly. On a system with libsqlite3-dev, -lsqlite3 also works.
LDLIBS ?= -l:libsqlite3.so.0 -lcrypto -lssl

hacko-server: hacko-server.cpp src/crypto.hpp src/json.hpp src/store.hpp src/sqlite.hpp src/encrypt.hpp src/features.hpp src/httpclient.hpp src/oidc.hpp
	$(CXX) $(CXXFLAGS) -o hacko-server hacko-server.cpp $(LDLIBS)

.PHONY: test test-node test-real clean
test: hacko-server
	node test-cpp.js

test-node:
	node test.js

test-real: hacko-server
	node test-real.js

clean:
	rm -f hacko-server
