CXX ?= g++
CXXFLAGS ?= -O2 -std=c++17 -pthread -Wall -Wextra
# SQLite runtime is present without the dev package, so link the versioned
# library directly. On a system with libsqlite3-dev, -lsqlite3 also works.
LDLIBS ?= -l:libsqlite3.so.0 -lcrypto -lssl -lz

all: hacko-server hacko-turn tools/hacko-loadtest

hacko-server: hacko-server.cpp src/crypto.hpp src/json.hpp src/store.hpp src/sqlite.hpp src/mysql.hpp src/encrypt.hpp src/features.hpp src/httpclient.hpp src/oidc.hpp
	$(CXX) $(CXXFLAGS) -o hacko-server hacko-server.cpp $(LDLIBS)

hacko-turn: hacko-turn.cpp
	$(CXX) $(CXXFLAGS) -o hacko-turn hacko-turn.cpp -lcrypto

tools/hacko-loadtest: tools/hacko-loadtest.cpp
	$(CXX) $(CXXFLAGS) -o tools/hacko-loadtest tools/hacko-loadtest.cpp

loadtest: tools/hacko-loadtest

.PHONY: all test test-node test-real test-turn loadtest clean
test: hacko-server
	node test-cpp.js

test-node:
	node test.js

test-real: hacko-server
	node test-real.js

test-turn: hacko-server hacko-turn
	node test-turn.js

clean:
	rm -f hacko-server hacko-turn tools/hacko-loadtest
