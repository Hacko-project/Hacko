package swarm

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"sort"
	"sync"
	"time"
)

type TrustLevel int

const (
	TrustObserver TrustLevel = iota
	TrustVoter
	TrustValidator
)

type ReputationScorer struct {
	mu          sync.RWMutex
	config      ConsensusConfig
	reputations map[string]*ReputationEntry
	seenGossip  map[string]time.Time
	secretKey   []byte
	peerID      string
}

// SetPeerID records this server's own id, so entries scored
// here are marked as local origin and echoes of them coming
// back from a peer are ignored.
func (rs *ReputationScorer) SetPeerID(id string) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.peerID = id
}

type ReputationEntry struct {
	IP              string
	Score           float64
	RequestPattern  float64
	PoWCompliance   float64
	ConnectionScore float64
	LastUpdated     time.Time
	LastDecay       time.Time
	Blocked         bool
	BlockCount      int
	// Origin is the server that scored this entry and
	// OriginTS when. Local entries have Origin == own peer
	// id, or empty before an id is set.
	Origin   string
	OriginTS time.Time
}

type RequestMetrics struct {
	RequestRate        int
	PoWVerified        bool
	ConnectionDuration time.Duration
	BehavioralData     string
}

func (r RequestMetrics) BehavioralFingerprint() string {
	return r.BehavioralData
}

func NewReputationScorer(config ConsensusConfig, secretKey []byte) *ReputationScorer {
	if config.MaxScore == 0 {
		config.MaxScore = 1.0
	}
	if config.MinScore == 0 {
		config.MinScore = 0.0
	}
	if config.Threshold == 0 {
		config.Threshold = 0.75
	}
	if config.DecayRate == 0 {
		config.DecayRate = 0.95
	}
	if config.DecayInterval == 0 {
		config.DecayInterval = 5 * time.Minute
	}
	if config.MaxReputations == 0 {
		config.MaxReputations = 100000
	}

	return &ReputationScorer{
		config:      config,
		reputations: make(map[string]*ReputationEntry),
		seenGossip:  make(map[string]time.Time),
		secretKey:   secretKey,
	}
}

// canonicalIP normalises reputation keys and refuses
// loopback, unspecified and multicast addresses.
func canonicalIP(raw string) (string, bool) {
	ip := net.ParseIP(raw)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() ||
		ip.IsMulticast() {
		return "", false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), true
	}
	return ip.String(), true
}

func (rs *ReputationScorer) Score(ip string, metrics RequestMetrics) float64 {
	clean, ok := canonicalIP(ip)
	if !ok {
		return rs.config.MaxScore
	}
	ip = clean
	rs.mu.Lock()
	defer rs.mu.Unlock()

	if metrics.RequestRate < 0 {
		metrics.RequestRate = 0
	}
	if metrics.ConnectionDuration < 0 {
		metrics.ConnectionDuration = 0
	}

	maxReputations := rs.config.MaxReputations
	if maxReputations <= 0 {
		maxReputations = 100_000
	}
	entry, exists := rs.reputations[ip]
	if !exists && len(rs.reputations) >= maxReputations {
		rs.evictOldest()
	}
	if !exists {
		entry = &ReputationEntry{
			IP:          ip,
			Score:       rs.config.MaxScore,
			LastUpdated: time.Now(),
			LastDecay:   time.Now(),
		}
		rs.reputations[ip] = entry
	}

	entry.RequestPattern = rs.scoreRequestPattern(metrics)
	entry.PoWCompliance = rs.scorePoWCompliance(metrics)
	entry.ConnectionScore = rs.scoreConnectionBehavior(metrics)

	newScore := entry.RequestPattern*0.4 + entry.PoWCompliance*0.35 + entry.ConnectionScore*0.25
	if newScore > rs.config.MaxScore {
		newScore = rs.config.MaxScore
	}
	if newScore < rs.config.MinScore {
		newScore = rs.config.MinScore
	}

	entry.Score = newScore
	if entry.Score > rs.config.MaxScore {
		entry.Score = rs.config.MaxScore
	}
	if entry.Score < rs.config.MinScore {
		entry.Score = rs.config.MinScore
	}
	wasBlocked := entry.Blocked
	entry.Blocked = entry.Score < rs.config.Threshold
	if entry.Blocked && !wasBlocked {
		entry.BlockCount++
	}
	entry.LastUpdated = time.Now()
	entry.LastDecay = entry.LastUpdated
	entry.Origin = rs.peerID
	entry.OriginTS = entry.LastUpdated

	return entry.Score
}

func (rs *ReputationScorer) scoreRequestPattern(metrics RequestMetrics) float64 {
	if metrics.RequestRate <= 0 {
		return 1.0
	}
	if metrics.RequestRate > 1000 {
		return 0.0
	}
	score := 1.0 - (float64(metrics.RequestRate) / 1000.0)
	if score < 0.0 {
		score = 0.0
	}
	return score
}

func (rs *ReputationScorer) scorePoWCompliance(metrics RequestMetrics) float64 {
	if !metrics.PoWVerified {
		return 0.5
	}
	return 1.0
}

func (rs *ReputationScorer) scoreConnectionBehavior(metrics RequestMetrics) float64 {
	if metrics.ConnectionDuration < 0 {
		return 0.5
	}
	if metrics.ConnectionDuration < 100*time.Millisecond {
		return 0.5
	}
	if metrics.ConnectionDuration > 5*time.Minute {
		return 1.0
	}
	score := float64(metrics.ConnectionDuration) / float64(5*time.Minute)
	if score > 1.0 {
		score = 1.0
	}
	return score
}

// Decay moves every score back toward full and lifts blocks
// that recover past the threshold. It returns copies of the
// entries that changed and were scored on this server, so
// the caller can gossip the recovery: without that, a peer
// kept the block until its own decay happened to run.
// Entries scored on a peer decay here silently too, so a
// dead origin server cannot leave a permanent block, but
// they are not re-gossiped as if this server scored them.
func (rs *ReputationScorer) Decay() []ReputationEntry {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	now := time.Now()
	var changed []ReputationEntry
	for ip, entry := range rs.reputations {
		elapsed := now.Sub(entry.LastDecay)
		if elapsed < rs.config.DecayInterval {
			continue
		}
		intervals := int(elapsed / rs.config.DecayInterval)
		oldScore, oldBlocked := entry.Score, entry.Blocked
		factor := math.Pow(rs.config.DecayRate, float64(intervals))
		entry.Score = rs.config.MaxScore -
			(rs.config.MaxScore-entry.Score)*factor
		if entry.Score > rs.config.MaxScore-0.001 {
			entry.Score = rs.config.MaxScore
		}
		if entry.Score < rs.config.MinScore {
			entry.Score = rs.config.MinScore
		}
		// Preserve the remainder so timing does not drift.
		entry.LastDecay = entry.LastDecay.Add(
			time.Duration(intervals) * rs.config.DecayInterval)
		if entry.Blocked && entry.Score >= rs.config.Threshold {
			entry.Blocked = false
		}
		local := entry.Origin == "" || entry.Origin == rs.peerID
		if local && (entry.Score != oldScore || entry.Blocked != oldBlocked) {
			entry.Origin = rs.peerID
			entry.OriginTS = now
			entry.LastUpdated = now
			changed = append(changed, *entry)
		}
		// Fully recovered entries leave the map. The gossip
		// copy above still carries the recovery to peers.
		if !entry.Blocked && entry.Score >= rs.config.MaxScore {
			delete(rs.reputations, ip)
		}
	}
	return changed
}

func (rs *ReputationScorer) Recover(ip string) (ReputationEntry, bool) {
	clean, ok := canonicalIP(ip)
	if !ok {
		return ReputationEntry{}, false
	}
	ip = clean
	rs.mu.Lock()
	defer rs.mu.Unlock()

	if entry, exists := rs.reputations[ip]; exists {
		entry.Score = math.Max(rs.config.MaxScore*0.8,
			rs.config.Threshold+0.05)
		if entry.Score > rs.config.MaxScore {
			entry.Score = rs.config.MaxScore
		}
		entry.LastDecay = time.Now()
		entry.Blocked = false
		entry.BlockCount = 0
		entry.LastUpdated = time.Now()
		entry.Origin = rs.peerID
		entry.OriginTS = entry.LastUpdated
		return *entry, true
	}
	return ReputationEntry{}, false
}

// RecordAbuse drops a score a step at a time, so one rate
// limit hit never blocks a real person sharing an address.
// About four reports take a fresh address under the default
// threshold. Returns the new score and whether it is blocked.
func (rs *ReputationScorer) RecordAbuse(ip string, weight float64) (float64, bool) {
	clean, ok := canonicalIP(ip)
	if !ok {
		return rs.config.MaxScore, false
	}
	ip = clean
	rs.mu.Lock()
	defer rs.mu.Unlock()
	// One report is one step, whoever asks. About four
	// reports block, one never does.
	if weight <= 0 || weight > 1 || math.IsNaN(weight) {
		weight = 1
	}
	maxReputations := rs.config.MaxReputations
	if maxReputations <= 0 {
		maxReputations = 100_000
	}
	entry, exists := rs.reputations[ip]
	if !exists && len(rs.reputations) >= maxReputations {
		rs.evictOldest()
	}
	if !exists {
		entry = &ReputationEntry{IP: ip, Score: rs.config.MaxScore,
			LastUpdated: time.Now(), LastDecay: time.Now()}
		rs.reputations[ip] = entry
	}
	entry.Score -= 0.07 * weight
	if entry.Score < rs.config.MinScore {
		entry.Score = rs.config.MinScore
	}
	entry.LastUpdated = time.Now()
	entry.LastDecay = entry.LastUpdated
	entry.Origin = rs.peerID
	entry.OriginTS = entry.LastUpdated
	if entry.Score < rs.config.Threshold && !entry.Blocked {
		entry.Blocked = true
		entry.BlockCount++
	}
	return entry.Score, entry.Blocked
}

func (rs *ReputationScorer) BlockedIPs() []string {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	out := []string{}
	for ip, entry := range rs.reputations {
		if entry.Blocked {
			out = append(out, ip)
		}
	}
	sort.Strings(out)
	return out
}

func (rs *ReputationScorer) IsBlocked(ip string) bool {
	if clean, ok := canonicalIP(ip); ok {
		ip = clean
	}
	rs.mu.RLock()
	defer rs.mu.RUnlock()

	if entry, exists := rs.reputations[ip]; exists {
		return entry.Blocked
	}
	return false
}

func (rs *ReputationScorer) GetScore(ip string) float64 {
	if clean, ok := canonicalIP(ip); ok {
		ip = clean
	}
	rs.mu.RLock()
	defer rs.mu.RUnlock()

	if entry, exists := rs.reputations[ip]; exists {
		return entry.Score
	}
	return rs.config.MaxScore
}

func (rs *ReputationScorer) Block(ip string) {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	if clean, ok := canonicalIP(ip); ok {
		ip = clean
	}
	if entry, exists := rs.reputations[ip]; exists {
		if !entry.Blocked {
			entry.BlockCount++
		}
		entry.Blocked = true
		if entry.BlockCount < 0 {
			entry.BlockCount = int(^uint(0) >> 1)
		}
		entry.LastUpdated = time.Now()
		entry.Origin = rs.peerID
		entry.OriginTS = entry.LastUpdated
	}
}

func (rs *ReputationScorer) MarshalEntry(ip string) *ReputationEntry {
	rs.mu.RLock()
	defer rs.mu.RUnlock()

	if entry, exists := rs.reputations[ip]; exists {
		e := *entry
		return &e
	}
	return nil
}

func (rs *ReputationScorer) evictOldest() {
	if len(rs.reputations) == 0 {
		return
	}
	// Unblocked entries go first, so a flood of new
	// addresses cannot evict a live block. Blocked entries
	// only go when every entry is blocked.
	var oldestIP string
	var oldestTime time.Time
	for _, wantBlocked := range []bool{false, true} {
		oldestIP = ""
		for ip, entry := range rs.reputations {
			if entry.Blocked != wantBlocked {
				continue
			}
			if oldestIP == "" || entry.LastUpdated.Before(oldestTime) {
				oldestIP = ip
				oldestTime = entry.LastUpdated
			}
		}
		if oldestIP != "" {
			break
		}
	}
	if oldestIP != "" {
		delete(rs.reputations, oldestIP)
	}
}

// UpdateFromGossip merges one signed update from a peer.
// The old merge blended scores 60/40, so an address blocked
// on the origin server (score 0.72) only reached 0.81 on a
// fresh peer and was never blocked there. Rules now:
//   - Echoes of this server's own entries are ignored.
//   - A newer update from the origin that set the entry is
//     adopted as is, score and blocked flag, so a block and
//     later a recovery both land exactly as scored.
//   - An update from a different origin only ever makes the
//     entry worse (lowest score wins). A peer recovering an
//     address cannot lift a block this server set itself.
//   - Stale copies (older OriginTS from the same origin)
//     are ignored, so out of order delivery is safe.
func (rs *ReputationScorer) UpdateFromGossip(update ScoreUpdate) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	if err := rs.verifySignature(update); err != nil {
		return err
	}

	now := time.Now()
	if update.Timestamp.After(now.Add(5*time.Minute)) || update.Timestamp.Before(now.Add(-5*time.Minute)) {
		return fmt.Errorf("timestamp outside clock skew window")
	}
	cleanIP, ok := canonicalIP(update.IP)
	if !ok {
		return fmt.Errorf("bad ip")
	}
	update.IP = cleanIP
	if update.OriginTS.IsZero() ||
		update.OriginTS.After(now.Add(5*time.Minute)) ||
		update.OriginTS.Before(now.Add(-7*24*time.Hour)) {
		return fmt.Errorf("origin timestamp out of range")
	}
	if math.IsNaN(update.Score) || math.IsInf(update.Score, 0) {
		return fmt.Errorf("bad score")
	}
	// Exact replay of a signed update is ignored.
	replayKey := hex.EncodeToString(update.Signature)
	if _, seen := rs.seenGossip[replayKey]; seen {
		return nil
	}
	if len(rs.seenGossip) >= 100000 {
		for k, at := range rs.seenGossip {
			if now.Sub(at) > 10*time.Minute {
				delete(rs.seenGossip, k)
			}
		}
	}
	if len(rs.seenGossip) < 100000 {
		rs.seenGossip[replayKey] = now
	}
	origin := update.Origin
	if origin == "" {
		origin = update.PeerID
	}
	if origin != "" && origin == rs.peerID {
		return nil
	}
	if update.Score > rs.config.MaxScore {
		update.Score = rs.config.MaxScore
	}
	if update.Score < rs.config.MinScore {
		update.Score = rs.config.MinScore
	}
	blocked := update.Blocked || update.Score < rs.config.Threshold

	entry, exists := rs.reputations[update.IP]
	if !exists {
		maxReputations := rs.config.MaxReputations
		if maxReputations <= 0 {
			maxReputations = 100_000
		}
		if len(rs.reputations) >= maxReputations {
			rs.evictOldest()
		}
		entry = &ReputationEntry{
			IP:          update.IP,
			Score:       update.Score,
			Blocked:     blocked,
			LastUpdated: now,
			LastDecay:   now,
			Origin:      origin,
			OriginTS:    update.OriginTS,
		}
		if blocked {
			entry.BlockCount = 1
		}
		rs.reputations[update.IP] = entry
		return nil
	}

	sameOrigin := origin != "" && origin == entry.Origin
	if sameOrigin {
		if !update.OriginTS.After(entry.OriginTS) {
			return nil
		}
		entry.Score = update.Score
		if blocked && !entry.Blocked {
			entry.BlockCount++
		}
		entry.Blocked = blocked
		entry.OriginTS = update.OriginTS
		entry.LastUpdated = now
		entry.LastDecay = now
		return nil
	}

	// Different origin: worst score wins, never a recovery.
	if update.Score < entry.Score {
		entry.Score = update.Score
		if blocked && !entry.Blocked {
			entry.BlockCount++
		}
		entry.Blocked = entry.Blocked || blocked
		entry.Origin = origin
		entry.OriginTS = update.OriginTS
		entry.LastUpdated = now
		entry.LastDecay = now
	}
	return nil
}

// EntriesForSync returns copies of entries worth pushing to
// a peer on anti-entropy: blocked ones first, then anything
// not back at full score, newest first, capped. A recovered
// entry still below full score is included, so an unblock
// that happened while the peer was down still reaches it.
func (rs *ReputationScorer) EntriesForSync(limit int) []ReputationEntry {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	if limit <= 0 {
		limit = 1000
	}
	out := make([]ReputationEntry, 0, len(rs.reputations))
	for _, entry := range rs.reputations {
		if entry.Blocked || entry.Score < rs.config.MaxScore-0.001 {
			out = append(out, *entry)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Blocked != out[j].Blocked {
			return out[i].Blocked
		}
		return out[i].LastUpdated.After(out[j].LastUpdated)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (rs *ReputationScorer) verifySignature(update ScoreUpdate) error {
	if len(update.Signature) == 0 {
		return fmt.Errorf("missing signature")
	}
	data, err := signingPayload(update)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}
	mac := hmac.New(sha256.New, rs.secretKey)
	mac.Write(data)
	expected := mac.Sum(nil)
	if !hmac.Equal(expected, update.Signature) {
		return fmt.Errorf("signature mismatch")
	}
	return nil
}
