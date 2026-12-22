#pragma once
// Storage backends. SQLite is the default, zero config. Set
// HACKO_DB=mysql plus HACKO_MYSQL_HOST/PORT/USER/PASSWORD/DATABASE to
// store everything in MySQL or MariaDB instead (src/mysql.hpp speaks
// the wire protocol, no client library needed). The Stmt wrapper below
// is the one interface the rest of Hacko uses: prepared statements
// only, values always bound, never pasted into SQL text.
// Minimal declarations for the stable SQLite C API subset Hacko uses.
// The runtime library is present without the development header, so the
// prototypes are declared here instead of including <sqlite3.h>.
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include "mysql.hpp"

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
int sqlite3_column_count(sqlite3_stmt* stmt);
const char* sqlite3_column_name(sqlite3_stmt* stmt, int col);
int sqlite3_finalize(sqlite3_stmt* stmt);
}

static sqlite3* g_sqlite = nullptr;
static bool g_useMysql = false;
static MysqlClient g_mysql;
static std::string g_mysqlDesc;  // host:port/database, never the password

static bool dbOpen() { return g_useMysql ? g_mysql.connected() : g_sqlite != nullptr; }
static void dbClose() {
  if (g_useMysql) g_mysql.close();
  if (g_sqlite) { sqlite3_close(g_sqlite); g_sqlite = nullptr; }
}

// Translate the SQLite-flavoured SQL Hacko writes into MySQL SQL.
// Only fixed statement shapes are translated, never user values.
static std::string mysqlSql(const std::string& sql) {
  std::string out;
  for (size_t i = 0; i < sql.size(); i++) {
    if (sql[i] == '?' && i + 1 < sql.size() &&
        sql[i + 1] >= '0' && sql[i + 1] <= '9') {
      out += '?';
      while (i + 1 < sql.size() && sql[i + 1] >= '0' && sql[i + 1] <= '9') i++;
    } else {
      out += sql[i];
    }
  }
  auto swap = [&](const char* from, const char* to) {
    size_t at = 0;
    while ((at = out.find(from, at)) != std::string::npos) {
      out.replace(at, std::strlen(from), to);
      at += std::strlen(to);
    }
  };
  swap("INSERT OR IGNORE INTO", "INSERT IGNORE INTO");
  // MariaDB accepts CREATE INDEX IF NOT EXISTS, MySQL 8 does not.
  // Strip it and let sqlExec ignore the duplicate-index error instead.
  swap("CREATE UNIQUE INDEX IF NOT EXISTS", "CREATE UNIQUE INDEX");
  swap("CREATE INDEX IF NOT EXISTS", "CREATE INDEX");
  // READS is a reserved word in MariaDB.
  swap("FROM reads", "FROM `reads`");
  swap("INTO reads", "INTO `reads`");
  if (out == "BEGIN IMMEDIATE" || out == "BEGIN") out = "START TRANSACTION";
  return out;
}

static bool sqlExec(const char* sql) {
  if (g_useMysql) {
    std::string text(sql);
    if (text.rfind("PRAGMA", 0) == 0) return true;  // SQLite only knob
    // Schema arrives as many statements in one string. Run them one by
    // one. Index creation may legitimately fail with "already exists"
    // on MySQL (no CREATE INDEX IF NOT EXISTS there), that is fine.
    size_t start = 0;
    while (start < text.size()) {
      size_t semi = text.find(';', start);
      std::string one = text.substr(
          start, semi == std::string::npos ? std::string::npos : semi - start);
      start = semi == std::string::npos ? text.size() : semi + 1;
      size_t first = one.find_first_not_of(" \t\r\n");
      if (first == std::string::npos) continue;
      one = one.substr(first);
      std::string err;
      if (!g_mysql.query(mysqlSql(one), err)) {
        bool indexExists = one.rfind("CREATE", 0) == 0 &&
                           one.find("INDEX") != std::string::npos &&
                           (err.find("1061") != std::string::npos ||
                            err.find("1060") != std::string::npos ||
                            err.find("Duplicate") != std::string::npos);
        if (indexExists) continue;
        std::fprintf(stderr, "[hacko] sql error: %s\n", err.c_str());
        return false;
      }
    }
    return true;
  }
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
  std::string sql_;
  std::vector<MyValue> binds_;
  std::vector<MyRow> rows_;
  size_t rowAt_ = 0;
  bool executed_ = false;
  bool failed_ = false;
  explicit Stmt(const char* sql) : sql_(sql) {
    if (g_useMysql) return;
    if (sqlite3_prepare_v2(g_sqlite, sql, -1, &s, nullptr) != SQLITE_OK) {
      std::fprintf(stderr, "[hacko] sql prepare failed: %s\n",
                   sqlite3_errmsg(g_sqlite));
      s = nullptr;
    }
  }
  ~Stmt() { if (s) sqlite3_finalize(s); }
  Stmt(const Stmt&) = delete;
  Stmt& operator=(const Stmt&) = delete;
  bool ok() const { return g_useMysql ? dbOpen() : s != nullptr; }
  void bind(int idx, const std::string& v) {
    if (g_useMysql) {
      if (static_cast<int>(binds_.size()) < idx) binds_.resize(idx);
      binds_[idx - 1] = MyValue::text(v);
      return;
    }
    sqlite3_bind_text(s, idx, v.data(), static_cast<int>(v.size()),
                      SQLITE_TRANSIENT);
  }
  void bind(int idx, const char* v) { bind(idx, std::string(v)); }
  void bind(int idx, long long v) {
    if (g_useMysql) {
      if (static_cast<int>(binds_.size()) < idx) binds_.resize(idx);
      binds_[idx - 1] = MyValue::integer(v);
      return;
    }
    sqlite3_bind_int64(s, idx, v);
  }
  void bind(int idx, int v) { bind(idx, static_cast<long long>(v)); }
  void bind(int idx, bool v) { bind(idx, static_cast<long long>(v ? 1 : 0)); }
  bool runMysql() {
    if (executed_) return !failed_;
    executed_ = true;
    std::string err;
    if (!g_mysql.execute(mysqlSql(sql_), binds_, &rows_, err)) {
      std::fprintf(stderr, "[hacko] sql step failed: %s\n", err.c_str());
      failed_ = true;
      return false;
    }
    return true;
  }
  bool stepRow() {
    if (g_useMysql) {
      if (!runMysql()) return false;
      if (rowAt_ >= rows_.size()) return false;
      rowAt_++;
      return true;
    }
    return s && sqlite3_step(s) == SQLITE_ROW;
  }
  bool stepDone() {
    if (g_useMysql) return runMysql();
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
    if (g_useMysql) {
      if (rowAt_ == 0 || rowAt_ > rows_.size()) return "";
      const MyRow& row = rows_[rowAt_ - 1];
      if (col < 0 || col >= static_cast<int>(row.size())) return "";
      return row[col].isNull ? "" : row[col].s;
    }
    const unsigned char* p = sqlite3_column_text(s, col);
    return p ? reinterpret_cast<const char*>(p) : "";
  }
  long long integer(int col) const {
    if (g_useMysql) {
      if (rowAt_ == 0 || rowAt_ > rows_.size()) return 0;
      const MyRow& row = rows_[rowAt_ - 1];
      if (col < 0 || col >= static_cast<int>(row.size())) return 0;
      return row[col].isInt ? row[col].i
                            : std::atoll(row[col].s.c_str());
    }
    return sqlite3_column_int64(s, col);
  }
  bool boolean(int col) const { return integer(col) != 0; }
};
