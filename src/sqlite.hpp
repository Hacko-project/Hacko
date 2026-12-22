#pragma once
// Minimal declarations for the stable SQLite C API subset Hacko uses.
// The runtime library is present without the development header, so the
// prototypes are declared here instead of including <sqlite3.h>.
#include <cstdint>
#include <cstdio>
#include <string>

struct sqlite3;
struct sqlite3_stmt;
typedef void (*sqlite3_destructor_type)(void*);
#define SQLITE_OK 0
#define SQLITE_ROW 100
#define SQLITE_DONE 101
#define SQLITE_OPEN_READWRITE 0x00000002
#define SQLITE_OPEN_CREATE 0x00000004
#define SQLITE_OPEN_FULLMUTEX 0x00010000
#define SQLITE_TRANSIENT ((sqlite3_destructor_type)-1)

extern "C" {
int sqlite3_open_v2(const char* filename, sqlite3** db, int flags, const char* vfs);
int sqlite3_close(sqlite3* db);
int sqlite3_exec(sqlite3* db, const char* sql,
                 int (*callback)(void*, int, char**, char**), void* arg,
                 char** errmsg);
const char* sqlite3_errmsg(sqlite3* db);
int sqlite3_prepare_v2(sqlite3* db, const char* sql, int nbyte,
                       sqlite3_stmt** stmt, const char** tail);
int sqlite3_bind_text(sqlite3_stmt* stmt, int idx, const char* text, int n,
                      sqlite3_destructor_type destructor);
int sqlite3_bind_int64(sqlite3_stmt* stmt, int idx, int64_t value);
int sqlite3_bind_null(sqlite3_stmt* stmt, int idx);
int sqlite3_step(sqlite3_stmt* stmt);
const unsigned char* sqlite3_column_text(sqlite3_stmt* stmt, int col);
int64_t sqlite3_column_int64(sqlite3_stmt* stmt, int col);
int sqlite3_column_type(sqlite3_stmt* stmt, int col);
int sqlite3_finalize(sqlite3_stmt* stmt);
}

static sqlite3* g_sqlite = nullptr;

static bool sqlExec(const char* sql) {
  if (!g_sqlite) return false;
  char* err = nullptr;
  int rc = sqlite3_exec(g_sqlite, sql, nullptr, nullptr, &err);
  if (rc != SQLITE_OK) {
    std::fprintf(stderr, "[hacko] sql error: %s\n",
                 err ? err : sqlite3_errmsg(g_sqlite));
    return false;
  }
  return true;
}

// Prepared statement wrapper. All values go through bind calls.
struct Stmt {
  sqlite3_stmt* s = nullptr;
  explicit Stmt(const char* sql) {
    if (sqlite3_prepare_v2(g_sqlite, sql, -1, &s, nullptr) != SQLITE_OK) {
      std::fprintf(stderr, "[hacko] sql prepare failed: %s\n",
                   sqlite3_errmsg(g_sqlite));
      s = nullptr;
    }
  }
  ~Stmt() { if (s) sqlite3_finalize(s); }
  Stmt(const Stmt&) = delete;
  Stmt& operator=(const Stmt&) = delete;
  bool ok() const { return s != nullptr; }
  void bind(int idx, const std::string& v) {
    sqlite3_bind_text(s, idx, v.data(), static_cast<int>(v.size()),
                      SQLITE_TRANSIENT);
  }
  void bind(int idx, const char* v) { bind(idx, std::string(v)); }
  void bind(int idx, long long v) { sqlite3_bind_int64(s, idx, v); }
  void bind(int idx, int v) { sqlite3_bind_int64(s, idx, v); }
  void bind(int idx, bool v) { sqlite3_bind_int64(s, idx, v ? 1 : 0); }
  bool stepRow() { return s && sqlite3_step(s) == SQLITE_ROW; }
  bool stepDone() {
    if (!s) return false;
    int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) {
      std::fprintf(stderr, "[hacko] sql step failed: %s\n",
                   sqlite3_errmsg(g_sqlite));
      return false;
    }
    return true;
  }
  std::string text(int col) const {
    const unsigned char* p = sqlite3_column_text(s, col);
    return p ? reinterpret_cast<const char*>(p) : "";
  }
  long long integer(int col) const { return sqlite3_column_int64(s, col); }
  bool boolean(int col) const { return integer(col) != 0; }
};
