package swarm

import (
	"fmt"
	"testing"
	"time"
)

func TestReputationScorer_Score(t *testing.T) {
	config := ConsensusConfig{
		Enabled:       true,
		MaxScore:      1.0,
		MinScore:      0.0,
		Threshold:     0.75,
		DecayRate:     0.95,
		DecayInterval: 5 * time.Minute,
	}
	scorer := NewReputationScorer(config, []byte("test-secret"))

	tests := []struct {
		name         string
		ip           string
		metrics      RequestMetrics
		wantMinScore float64
		wantMaxScore float64
	}{
		{
			name:         "high_rate_low_score",
			ip:           "198.51.100.1",
			metrics:      RequestMetrics{RequestRate: 1000, PoWVerified: false, ConnectionDuration: 50 * time.Millisecond},
			wantMinScore: 0.0,
			wantMaxScore: 0.4,
		},
		{
			name:         "low_rate_high_score",
			ip:           "198.51.100.2",
			metrics:      RequestMetrics{RequestRate: 10, PoWVerified: true, ConnectionDuration: 10 * time.Minute},
			wantMinScore: 0.85,
			wantMaxScore: 1.0,
		},
		{
			name:         "negative_metrics_clamped",
			ip:           "198.51.100.3",
			metrics:      RequestMetrics{RequestRate: -10, PoWVerified: false, ConnectionDuration: -1 * time.Minute},
			wantMinScore: 0.0,
			wantMaxScore: 1.0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score := scorer.Score(tt.ip, tt.metrics)
			if score < tt.wantMinScore || score > tt.wantMaxScore {
				t.Errorf("Score() = %v, want between %v and %v", score, tt.wantMinScore, tt.wantMaxScore)
			}
		})
	}
}

func TestReputationScorer_Decay(t *testing.T) {
	config := ConsensusConfig{
		Enabled:       true,
		MaxScore:      1.0,
		MinScore:      0.0,
		Threshold:     0.75,
		DecayRate:     0.95,
		DecayInterval: 1 * time.Millisecond,
	}
	scorer := NewReputationScorer(config, []byte("test-secret"))

	scorer.Score("198.51.100.1", RequestMetrics{RequestRate: 1000, PoWVerified: false, ConnectionDuration: 50 * time.Millisecond})
	scoreBefore := scorer.GetScore("198.51.100.1")

	time.Sleep(2 * time.Millisecond)
	scorer.Decay()
	scoreAfter := scorer.GetScore("198.51.100.1")

	if scoreAfter <= scoreBefore {
		t.Errorf("Decay() did not increase score: before=%v, after=%v", scoreBefore, scoreAfter)
	}
}

func TestReputationScorer_Recover(t *testing.T) {
	config := ConsensusConfig{
		Enabled:       true,
		MaxScore:      1.0,
		MinScore:      0.0,
		Threshold:     0.75,
		DecayRate:     0.95,
		DecayInterval: 5 * time.Minute,
	}
	scorer := NewReputationScorer(config, []byte("test-secret"))

	scorer.Score("198.51.100.1", RequestMetrics{RequestRate: 1000, PoWVerified: false, ConnectionDuration: 50 * time.Millisecond})
	scorer.Block("198.51.100.1")

	if !scorer.IsBlocked("198.51.100.1") {
		t.Error("IP should be blocked")
	}

	scorer.Recover("198.51.100.1")
	if scorer.IsBlocked("198.51.100.1") {
		t.Error("IP should not be blocked after recover")
	}
	if scorer.GetScore("198.51.100.1") < 0.7 {
		t.Errorf("Score after recover = %v, want >= 0.7", scorer.GetScore("198.51.100.1"))
	}
}

func TestReputationScorer_BlockCountOverflow(t *testing.T) {
	config := ConsensusConfig{
		Enabled:       true,
		MaxScore:      1.0,
		MinScore:      0.0,
		Threshold:     0.75,
		DecayRate:     0.95,
		DecayInterval: 5 * time.Minute,
	}
	scorer := NewReputationScorer(config, []byte("test-secret"))

	scorer.Score("198.51.100.1", RequestMetrics{RequestRate: 1000, PoWVerified: false, ConnectionDuration: 50 * time.Millisecond})
	for i := 0; i < 10000; i++ {
		scorer.Block("198.51.100.1")
	}
	if scorer.MarshalEntry("198.51.100.1").BlockCount < 0 {
		t.Error("BlockCount overflowed")
	}
}

func TestReputationScorer_MaxEntries(t *testing.T) {
	config := ConsensusConfig{
		Enabled:        true,
		MaxScore:       1.0,
		MinScore:       0.0,
		Threshold:      0.75,
		DecayRate:      0.95,
		DecayInterval:  5 * time.Minute,
		MaxReputations: 100,
	}
	scorer := NewReputationScorer(config, []byte("test-secret"))

	for i := 0; i < 200; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i%256)
		scorer.Score(ip, RequestMetrics{RequestRate: 10, PoWVerified: true, ConnectionDuration: time.Minute})
	}

	if len(scorer.reputations) > 100 {
		t.Errorf("reputations map size = %d, want <= 100", len(scorer.reputations))
	}
}

func TestGossipProtocol_AddPeer(t *testing.T) {
	config := ConsensusConfig{
		Enabled:  true,
		MaxPeers: 10,
	}
	gossip := NewGossipProtocol(config, []byte("test-secret"), nil)

	gossip.AddPeer("peer1", "addr1", TrustVoter, []byte("12345678901234567890123456789012"))
	if gossip.PeerCount() != 1 {
		t.Errorf("PeerCount() = %d, want 1", gossip.PeerCount())
	}

	// A short shared secret still counts: rejecting it
	// silently dropped every peer and gossip never ran.
	gossip.AddPeer("peer2", "addr2", TrustObserver, []byte("short"))
	if gossip.PeerCount() != 2 {
		t.Errorf("PeerCount() = %d, want 2 (short secret accepted)", gossip.PeerCount())
	}
	gossip.AddPeer("peer3", "addr3", TrustObserver, nil)
	if gossip.PeerCount() != 2 {
		t.Errorf("PeerCount() = %d, want 2 (empty secret rejected)", gossip.PeerCount())
	}
}

func TestGossipProtocol_MaxPeers(t *testing.T) {
	config := ConsensusConfig{
		Enabled:  true,
		MaxPeers: 2,
	}
	gossip := NewGossipProtocol(config, []byte("test-secret"), nil)

	gossip.AddPeer("peer1", "addr1", TrustVoter, []byte("12345678901234567890123456789012"))
	gossip.AddPeer("peer2", "addr2", TrustVoter, []byte("12345678901234567890123456789012"))
	gossip.AddPeer("peer3", "addr3", TrustVoter, []byte("12345678901234567890123456789012"))

	if gossip.PeerCount() != 2 {
		t.Errorf("PeerCount() = %d, want 2", gossip.PeerCount())
	}
}

func TestRecordAbuseGradualBlock(t *testing.T) {
	config := ConsensusConfig{Enabled: true, MaxScore: 1.0,
		Threshold: 0.75, DecayInterval: 5 * time.Minute}
	engine := NewConsensusEngine(config, []byte("test-secret"),
		nil, nil, nil)
	ip := "198.51.100.9"
	if _, blocked := engine.RecordAbuse(ip, 1); blocked {
		t.Error("one abuse report must not block")
	}
	blocked := false
	for i := 0; i < 5 && !blocked; i++ {
		_, blocked = engine.RecordAbuse(ip, 1)
	}
	if !blocked || !engine.IsBlocked(ip) {
		t.Error("repeat abuse should block")
	}
	found := false
	for _, got := range engine.BlockedIPs() {
		if got == ip {
			found = true
		}
	}
	if !found {
		t.Error("blocked list should contain the IP")
	}
	if engine.IsBlocked("198.51.100.10") {
		t.Error("other IP must stay unblocked")
	}
}

// Two engines, one secret: abuse on A must block on B with
// no local abuse on B, recovery on A must unblock B, and a
// wrong secret or tampered update must be refused.
func TestGossipMergeBlockAndRecover(t *testing.T) {
	config := ConsensusConfig{Enabled: true, MaxScore: 1.0,
		Threshold: 0.75, DecayInterval: 5 * time.Minute,
		PeerID: "a"}
	secret := []byte("shared-test-secret")
	a := NewConsensusEngine(config, secret, nil, nil, nil)
	config.PeerID = "b"
	b := NewConsensusEngine(config, secret, nil, nil, nil)
	ip := "198.51.100.20"

	blocked := false
	for i := 0; i < 6 && !blocked; i++ {
		_, blocked = a.RecordAbuse(ip, 1)
	}
	if !blocked {
		t.Fatal("repeat abuse should block on A")
	}
	// Feed A's sync updates to B the way anti-entropy does.
	for _, update := range a.syncUpdates() {
		if err := b.scorer.UpdateFromGossip(update); err != nil {
			t.Fatalf("B refused A's update: %v", err)
		}
	}
	if !b.IsBlocked(ip) {
		t.Errorf("B should block %s from gossip alone, score %v",
			ip, b.GetScore(ip))
	}
	if b.IsBlocked("198.51.100.21") {
		t.Error("other address must stay unblocked on B")
	}

	// Tampered and wrong-secret updates are refused.
	good := a.gossip.CreateUpdate("198.51.100.22", 0.1, true,
		"a", time.Now(), "a")
	bad := good
	bad.Score = 0.0
	if err := b.scorer.UpdateFromGossip(bad); err == nil {
		t.Error("tampered update should be refused")
	}
	wrong := NewGossipProtocol(config, []byte("wrong-secret"), nil)
	forged := wrong.CreateUpdate("198.51.100.23", 0.1, true,
		"a", time.Now(), "a")
	if err := b.scorer.UpdateFromGossip(forged); err == nil {
		t.Error("wrong secret update should be refused")
	}
	if b.IsBlocked("198.51.100.22") || b.IsBlocked("198.51.100.23") {
		t.Error("refused updates must not block anyone")
	}

	// Recovery on the origin unblocks the peer.
	a.Recover(ip)
	for _, update := range a.syncUpdates() {
		if err := b.scorer.UpdateFromGossip(update); err != nil {
			t.Fatalf("B refused A's recovery: %v", err)
		}
	}
	if b.IsBlocked(ip) {
		t.Error("B should unblock after A recovers")
	}

	// A stale copy of the old block must not re-block.
	stale := a.gossip.CreateUpdate(ip, 0.5, true, "a",
		time.Now().Add(-time.Minute), "a")
	if err := b.scorer.UpdateFromGossip(stale); err != nil {
		t.Fatalf("stale update errored: %v", err)
	}
	if b.IsBlocked(ip) {
		t.Error("stale update must not re-block")
	}

	// A peer recovery cannot lift a block B set itself.
	local := "198.51.100.24"
	for i := 0; i < 6 && !b.IsBlocked(local); i++ {
		b.RecordAbuse(local, 1)
	}
	if !b.IsBlocked(local) {
		t.Fatal("local abuse should block on B")
	}
	peerRecovery := a.gossip.CreateUpdate(local, 1.0, false,
		"a", time.Now(), "a")
	if err := b.scorer.UpdateFromGossip(peerRecovery); err != nil {
		t.Fatalf("peer recovery errored: %v", err)
	}
	if !b.IsBlocked(local) {
		t.Error("peer recovery must not lift a local block")
	}
}
