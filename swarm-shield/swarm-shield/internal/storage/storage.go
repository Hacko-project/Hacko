// Storage, restored from the original repo and kept in memory.
// Same job as the original Postgres store (API keys, audit log
// entries, metrics snapshots) with no database and no setup.
// Entries are capped so a flood cannot grow memory forever.
// Nothing here survives a restart, same as Hacko sessions on a
// fresh Actions run.
package storage

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	maxAuditLogs = 10000
	maxSnapshots = 1000
	maxAPIKeys   = 10000
)

type apiKey struct {
	name      string
	active    bool
	createdAt time.Time
	lastUsed  time.Time
	revokedAt time.Time
}

type Store struct {
	mu        sync.Mutex
	keys      map[string]*apiKey
	auditLogs []AuditLogEntry
	snapshots []MetricsSnapshot
	closed    bool
}

func NewStore() (*Store, error) {
	return &Store{keys: make(map[string]*apiKey)}, nil
}

func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
}

func (s *Store) Ping(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("storage closed")
	}
	return nil
}

func (s *Store) SaveAPIKey(ctx context.Context, keyHash, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.keys[keyHash]; exists {
		return errors.New("api key already exists")
	}
	if len(s.keys) >= maxAPIKeys {
		return errors.New("api key storage full")
	}
	s.keys[keyHash] = &apiKey{name: name, active: true, createdAt: time.Now()}
	return nil
}

func (s *Store) RevokeAPIKey(ctx context.Context, keyHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, ok := s.keys[keyHash]; ok {
		k.active = false
		k.revokedAt = time.Now()
	}
	return nil
}

func (s *Store) UpdateAPIKeyLastUsed(ctx context.Context, keyHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, ok := s.keys[keyHash]; ok {
		k.lastUsed = time.Now()
	}
	return nil
}

func (s *Store) SaveAuditLog(ctx context.Context, entry *AuditLogEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auditLogs = append(s.auditLogs, *entry)
	if len(s.auditLogs) > maxAuditLogs {
		s.auditLogs = s.auditLogs[len(s.auditLogs)-maxAuditLogs:]
	}
	return nil
}

func (s *Store) SaveMetricsSnapshot(ctx context.Context, snapshot *MetricsSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snapshots = append(s.snapshots, *snapshot)
	if len(s.snapshots) > maxSnapshots {
		s.snapshots = s.snapshots[len(s.snapshots)-maxSnapshots:]
	}
	return nil
}

// Counts reports how much is stored, for /api/stats.
func (s *Store) Counts() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]int{
		"storedApiKeys":   len(s.keys),
		"storedAuditLogs": len(s.auditLogs),
		"storedSnapshots": len(s.snapshots),
	}
}

type AuditLogEntry struct {
	EventType    string
	Actor        string
	APIKeyPrefix string
	Endpoint     string
	Method       string
	Status       int
	DurationMs   int64
	UserAgent    string
	IPAddress    string
	Metadata     map[string]interface{}
}

type MetricsSnapshot struct {
	TotalRequests uint64
	PoWVerified   uint64
	P2PHits       uint64
	OriginHits    uint64
	PeerCount     int
}
