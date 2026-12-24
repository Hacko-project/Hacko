package swarm

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"swarm-shield/internal/audit"
	"swarm-shield/internal/metrics"
	"swarm-shield/internal/ratelimit"
)

var ErrSwarmDisabled = errors.New("swarm consensus engine is disabled")

type ConsensusEngine struct {
	config      ConsensusConfig
	scorer      *ReputationScorer
	gossip      *GossipProtocol
	metrics     *metrics.Metrics
	audit       *audit.Logger
	rateLimiter *ratelimit.RateLimiter
	secretKey   []byte
	peerID      string
	stopChan    chan struct{}
	stopOnce    sync.Once
	startOnce   sync.Once
	decayTicker *time.Ticker
}

func NewConsensusEngine(config ConsensusConfig, secretKey []byte, m *metrics.Metrics, a *audit.Logger, rl *ratelimit.RateLimiter) *ConsensusEngine {
	if !config.Enabled {
		return nil
	}

	config.Normalize()

	peerID := config.PeerID
	if peerID == "" {
		peerID = generatePeerID()
	}
	scorer := NewReputationScorer(config, secretKey)
	scorer.SetPeerID(peerID)
	gossip := NewGossipProtocol(config, secretKey, m)

	engine := &ConsensusEngine{
		config:      config,
		scorer:      scorer,
		gossip:      gossip,
		metrics:     m,
		audit:       a,
		rateLimiter: rl,
		secretKey:   secretKey,
		peerID:      peerID,
		stopChan:    make(chan struct{}),
	}
	gossip.SyncProvider = engine.syncUpdates
	return engine
}

// syncUpdates builds signed anti-entropy updates from the
// current entries, preserving origin so a peer that was down
// merges blocks and unblocks in the right order.
func (c *ConsensusEngine) syncUpdates() []ScoreUpdate {
	entries := c.scorer.EntriesForSync(1000)
	updates := make([]ScoreUpdate, 0, len(entries))
	for _, entry := range entries {
		origin := entry.Origin
		if origin == "" {
			origin = c.peerID
		}
		updates = append(updates, c.gossip.CreateUpdate(
			entry.IP, entry.Score, entry.Blocked,
			origin, entry.OriginTS, c.peerID))
	}
	return updates
}

func (c *ConsensusEngine) gossipEntry(entry ReputationEntry) {
	origin := entry.Origin
	if origin == "" {
		origin = c.peerID
	}
	update := c.gossip.CreateUpdate(entry.IP, entry.Score,
		entry.Blocked, origin, entry.OriginTS, c.peerID)
	c.gossip.PropagateUpdate(update)
	if c.metrics != nil && c.metrics.ConsensusGossipMessages != nil {
		c.metrics.ConsensusGossipMessages.Inc()
	}
}

func (c *ConsensusEngine) Start() {
	if c == nil {
		return
	}

	c.startOnce.Do(func() {
		c.gossip.Start()
		c.decayTicker = time.NewTicker(c.config.DecayInterval)
		go c.decayLoop()
	})
}

func (c *ConsensusEngine) Stop() {
	if c == nil {
		return
	}

	c.stopOnce.Do(func() {
		close(c.stopChan)
	})
	if c.decayTicker != nil {
		c.decayTicker.Stop()
	}
	c.gossip.Stop()
}

func (c *ConsensusEngine) decayLoop() {
	for {
		select {
		case <-c.decayTicker.C:
			// Gossip recoveries scored here, so peers lift
			// the block when this server does instead of
			// waiting for their own decay.
			for _, entry := range c.scorer.Decay() {
				c.gossipEntry(entry)
			}
		case <-c.stopChan:
			return
		}
	}
}

func (c *ConsensusEngine) RecordObservation(ip string, rm RequestMetrics) {
	if c == nil {
		return
	}

	wasBlocked := c.scorer.IsBlocked(ip)
	score := c.scorer.Score(ip, rm)
	if score < c.config.Threshold {
		c.scorer.Block(ip)
		if !wasBlocked && c.metrics != nil && c.metrics.ConsensusBlocks != nil {
			c.metrics.ConsensusBlocks.Inc()
		}
		if c.audit != nil {
			c.audit.Log(nil, &audit.Event{
				ID:        generateEventID(),
				Type:      "consensus_block",
				IPAddress: ip,
				Status:    http.StatusForbidden,
			})
		}
	}

	if entry := c.scorer.MarshalEntry(ip); entry != nil {
		c.gossipEntry(*entry)
	}
}

// RecordAbuse is the Hacko path: Hacko reports a rate limit
// hit, the score drops a step, repeat abuse blocks the IP and
// the update gossips to peer servers.
func (c *ConsensusEngine) RecordAbuse(ip string, weight float64) (float64, bool) {
	if c == nil || ip == "" {
		return 0, false
	}
	wasBlocked := c.scorer.IsBlocked(ip)
	score, blocked := c.scorer.RecordAbuse(ip, weight)
	if blocked && !wasBlocked && c.metrics != nil &&
		c.metrics.ConsensusBlocks != nil {
		c.metrics.ConsensusBlocks.Inc()
	}
	if entry := c.scorer.MarshalEntry(ip); entry != nil {
		c.gossipEntry(*entry)
	}
	return score, blocked
}

func (c *ConsensusEngine) BlockedIPs() []string {
	if c == nil {
		return []string{}
	}
	return c.scorer.BlockedIPs()
}

func (c *ConsensusEngine) IsBlocked(ip string) bool {
	if c == nil {
		return false
	}
	return c.scorer.IsBlocked(ip)
}

func (c *ConsensusEngine) CheckConsensus(ip string) (bool, string) {
	if c == nil {
		return false, ""
	}

	if c.scorer == nil {
		return false, ""
	}

	if c.scorer.IsBlocked(ip) {
		return true, "blocked"
	}

	if c.rateLimiter != nil {
		if !c.rateLimiter.Allow("consensus:" + ip) {
			return true, "rate_limited"
		}
	}

	return false, ""
}

func (c *ConsensusEngine) GetScore(ip string) float64 {
	if c == nil {
		return 0.0
	}
	return c.scorer.GetScore(ip)
}

func (c *ConsensusEngine) Recover(ip string) {
	if c == nil {
		return
	}
	if entry, ok := c.scorer.Recover(ip); ok {
		c.gossipEntry(entry)
	}
}

func (c *ConsensusEngine) AddPeer(id, address string, trustLevel TrustLevel, key []byte) {
	if c == nil {
		return
	}
	c.gossip.AddPeer(id, address, trustLevel, key)
}

// HandleGossipMessage takes one signed update, or a batch
// {"updates":[...]} from an anti-entropy push. Any bad
// signature in the batch refuses the whole batch.
func (c *ConsensusEngine) HandleGossipMessage(data []byte) error {
	if c == nil {
		return ErrSwarmDisabled
	}
	var batch struct {
		Updates []ScoreUpdate `json:"updates"`
	}
	if err := json.Unmarshal(data, &batch); err == nil &&
		len(batch.Updates) > 0 {
		if len(batch.Updates) > 1000 {
			return errors.New("gossip batch too large")
		}
		// Validate every signature before applying any, so
		// a bad update cannot leave a half applied batch.
		for _, update := range batch.Updates {
			if err := c.scorer.verifySignature(update); err != nil {
				return err
			}
		}
		for _, update := range batch.Updates {
			if err := c.scorer.UpdateFromGossip(update); err != nil {
				return err
			}
			c.gossip.RecordSuccess(update.PeerID)
		}
		return nil
	}
	var update ScoreUpdate
	if err := json.Unmarshal(data, &update); err != nil {
		return err
	}
	if err := c.scorer.UpdateFromGossip(update); err != nil {
		return err
	}
	c.gossip.RecordSuccess(update.PeerID)
	return nil
}

func (c *ConsensusEngine) Stats() map[string]interface{} {
	if c == nil {
		return nil
	}

	return map[string]interface{}{
		"peerId":             c.peerID,
		"consensusPeerCount": c.gossip.PeerCount(),
		"enabled":            c.config.Enabled,
		"threshold":          c.config.Threshold,
		"blockedCount":       len(c.scorer.BlockedIPs()),
	}
}

func generatePeerID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return hex.EncodeToString([]byte(time.Now().Format("20060102-150405")))[:16]
	}
	return hex.EncodeToString(buf)
}

func generateEventID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return time.Now().Format("20060102-150405-") + fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

func randomString(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		for i := range b {
			b[i] = letters[int(time.Now().UnixNano())%len(letters)]
		}
		return string(b)
	}
	for i := range b {
		b[i] = letters[int(b[i])%len(letters)]
	}
	return string(b)
}
