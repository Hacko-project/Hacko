package swarm

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"swarm-shield/internal/metrics"
)

// ScoreUpdate is one signed reputation update. Timestamp is
// when this copy was sent, so a resync push of an older entry
// is not refused as stale. Origin and OriginTS say which
// server first scored the address and when, so receivers can
// tell a fresh update from an echo or an out of order copy,
// and a recovery from the origin server can lift a block it
// set while a recovery from elsewhere cannot lift a local
// block.
type ScoreUpdate struct {
	IP        string    `json:"ip"`
	Score     float64   `json:"score"`
	Blocked   bool      `json:"blocked"`
	Timestamp time.Time `json:"timestamp"`
	PeerID    string    `json:"peerId"`
	Origin    string    `json:"origin"`
	OriginTS  time.Time `json:"originTs"`
	Signature []byte    `json:"signature"`
}

func signingPayload(update ScoreUpdate) ([]byte, error) {
	return json.Marshal(struct {
		IP       string    `json:"ip"`
		Score    float64   `json:"score"`
		Blocked  bool      `json:"blocked"`
		TS       time.Time `json:"ts"`
		Peer     string    `json:"peer"`
		Origin   string    `json:"origin"`
		OriginTS time.Time `json:"originTs"`
	}{
		IP:       update.IP,
		Score:    update.Score,
		Blocked:  update.Blocked,
		TS:       update.Timestamp,
		Peer:     update.PeerID,
		Origin:   update.Origin,
		OriginTS: update.OriginTS,
	})
}

type GossipProtocol struct {
	mu         sync.RWMutex
	peers      map[string]*PeerInfo
	config     ConsensusConfig
	secretKey  []byte
	metrics    *metrics.Metrics
	stopChan   chan struct{}
	stopOnce   sync.Once
	backoffMap map[string]time.Time
	// SyncProvider returns the current reputation entries as
	// signed updates for anti-entropy pushes, so a peer that
	// was down catches up on blocks and unblocks it missed.
	SyncProvider func() []ScoreUpdate
}

type PeerInfo struct {
	ID         string
	Address    string
	TrustLevel TrustLevel
	LastSeen   time.Time
	FailCount  int
	Backoff    time.Duration
	Key        []byte
}

func NewGossipProtocol(config ConsensusConfig, secretKey []byte, m *metrics.Metrics) *GossipProtocol {
	if config.MaxPeers == 0 {
		config.MaxPeers = 1000
	}
	return &GossipProtocol{
		peers:      make(map[string]*PeerInfo),
		config:     config,
		secretKey:  secretKey,
		metrics:    m,
		stopChan:   make(chan struct{}),
		backoffMap: make(map[string]time.Time),
	}
}

func (g *GossipProtocol) Start() {
	if g.config.GossipInterval <= 0 {
		g.config.GossipInterval = 2 * time.Second
	}
	if g.config.AntiEntropyInterval <= 0 {
		g.config.AntiEntropyInterval = 30 * time.Second
	}
	go g.gossipLoop()
	go g.antiEntropyLoop()
}

func (g *GossipProtocol) Stop() {
	g.stopOnce.Do(func() {
		close(g.stopChan)
	})
}

func (g *GossipProtocol) AddPeer(id, address string, trustLevel TrustLevel, key []byte) {
	// Any non-empty shared secret works. The old 32 byte
	// minimum silently dropped every peer when Sami set a
	// shorter CONSENSUS_SECRET, so gossip never ran.
	if len(key) == 0 || id == "" || address == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, exists := g.peers[id]; !exists &&
		g.config.MaxPeers > 0 && len(g.peers) >= g.config.MaxPeers {
		return
	}
	g.peers[id] = &PeerInfo{
		ID:         id,
		Address:    address,
		TrustLevel: trustLevel,
		LastSeen:   time.Now(),
		Key:        key,
	}
}

func (g *GossipProtocol) RemovePeer(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.peers, id)
	delete(g.backoffMap, id)
}

func (g *GossipProtocol) gossipLoop() {
	ticker := time.NewTicker(g.config.GossipInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			g.propagate()
		case <-g.stopChan:
			return
		}
	}
}

func (g *GossipProtocol) antiEntropyLoop() {
	ticker := time.NewTicker(g.config.AntiEntropyInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			g.antiEntropy()
		case <-g.stopChan:
			return
		}
	}
}

func (g *GossipProtocol) propagate() {
	g.mu.RLock()
	available := make([]*PeerInfo, 0, len(g.peers))
	for _, p := range g.peers {
		if g.isPeerAvailable(p) {
			available = append(available, p)
		}
	}
	g.mu.RUnlock()

	for _, p := range available {
		g.sendKeepalive(p)
	}
}

func (g *GossipProtocol) antiEntropy() {
	g.mu.RLock()
	available := make([]*PeerInfo, 0, len(g.peers))
	for _, p := range g.peers {
		if g.isPeerAvailable(p) {
			available = append(available, p)
		}
	}
	g.mu.RUnlock()

	for _, p := range available {
		g.requestSync(p)
	}
}

func (g *GossipProtocol) isPeerAvailable(p *PeerInfo) bool {
	// Only backoff gates retries. Gating on LastSeen meant a
	// peer that was down past PeerTimeout was never tried
	// again, so gossip never resumed when it came back.
	if until, hasBackoff := g.backoffMap[p.ID]; hasBackoff && time.Now().Before(until) {
		return false
	}
	return true
}

var gossipClient = &http.Client{Timeout: 3 * time.Second}

// peerURL joins a peer base address like http://host:8080 with a path.
func peerURL(address, path string) string {
	return strings.TrimRight(address, "/") + path
}

func (g *GossipProtocol) sendKeepalive(p *PeerInfo) {
	resp, err := gossipClient.Get(peerURL(p.Address, "/healthz"))
	if err != nil {
		g.RecordFailure(p.ID)
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		g.RecordSuccess(p.ID)
	} else {
		g.RecordFailure(p.ID)
	}
}

// requestSync is the anti-entropy push: send every current
// entry this server knows, blocked first, so a peer that was
// down learns blocks it missed and unblocks that happened
// while it was away. Without a provider it is a keepalive.
func (g *GossipProtocol) requestSync(p *PeerInfo) {
	if g.SyncProvider == nil {
		g.sendKeepalive(p)
		return
	}
	updates := g.SyncProvider()
	if len(updates) == 0 {
		g.sendKeepalive(p)
		return
	}
	data, err := json.Marshal(struct {
		Updates []ScoreUpdate `json:"updates"`
	}{Updates: updates})
	if err != nil {
		return
	}
	g.postGossip(p, data)
}

func (g *GossipProtocol) RecordFailure(peerID string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if p, exists := g.peers[peerID]; exists {
		p.FailCount++
		if p.Backoff == 0 {
			p.Backoff = 1 * time.Second
		} else {
			p.Backoff *= 2
			if p.Backoff > 30*time.Second {
				p.Backoff = 30 * time.Second
			}
		}
		g.backoffMap[peerID] = time.Now().Add(p.Backoff)
		p.LastSeen = time.Now()
	}
}

func (g *GossipProtocol) RecordSuccess(peerID string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if p, exists := g.peers[peerID]; exists {
		p.FailCount = 0
		p.Backoff = 0
		delete(g.backoffMap, peerID)
		p.LastSeen = time.Now()
	}
}

func (g *GossipProtocol) CreateScoreUpdate(ip string, score float64, peerID string) ScoreUpdate {
	return g.CreateUpdate(ip, score, false, peerID, time.Now(), peerID)
}

// CreateUpdate signs one update. Origin and OriginTS are
// preserved on resync pushes so the receiver can order it
// against what it already has.
func (g *GossipProtocol) CreateUpdate(ip string, score float64, blocked bool, origin string, originTS time.Time, peerID string) ScoreUpdate {
	if origin == "" {
		origin = peerID
	}
	if originTS.IsZero() {
		originTS = time.Now()
	}
	update := ScoreUpdate{
		IP:        ip,
		Score:     score,
		Blocked:   blocked,
		Timestamp: time.Now(),
		PeerID:    peerID,
		Origin:    origin,
		OriginTS:  originTS,
	}
	payload, err := signingPayload(update)
	if err == nil {
		mac := hmac.New(sha256.New, g.secretKey)
		mac.Write(payload)
		update.Signature = mac.Sum(nil)
	}
	return update
}

func (g *GossipProtocol) PeerCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.peers)
}

func (g *GossipProtocol) PropagateUpdate(update ScoreUpdate) {
	g.mu.RLock()
	available := make([]*PeerInfo, 0, len(g.peers))
	for _, p := range g.peers {
		if g.isPeerAvailable(p) {
			available = append(available, p)
		}
	}
	g.mu.RUnlock()

	// Send in parallel and do not hold up the abuse report
	// that triggered this: a dead peer must not slow Hacko
	// down. Out of order copies are dropped by OriginTS.
	for _, p := range available {
		go g.sendUpdate(p, update)
	}
}

func (g *GossipProtocol) sendUpdate(p *PeerInfo, update ScoreUpdate) {
	data, err := json.Marshal(update)
	if err != nil {
		return
	}
	g.postGossip(p, data)
}

func (g *GossipProtocol) postGossip(p *PeerInfo, data []byte) {
	if len(data) > 1<<20 {
		g.RecordFailure(p.ID)
		return
	}
	resp, err := gossipClient.Post(peerURL(p.Address, "/api/consensus/gossip"),
		"application/json", bytes.NewReader(data))
	if err != nil {
		g.RecordFailure(p.ID)
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		g.RecordSuccess(p.ID)
	} else {
		g.RecordFailure(p.ID)
	}
}
