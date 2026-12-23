// Metrics, restored from the original repo and kept in memory.
// Same counters, gauges and histograms as the original, plain
// standard library only: no Prometheus, no Grafana, no setup.
// GET /metrics prints them as plain text lines.
package metrics

import (
	"fmt"
	"math"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type Counter struct{ v atomic.Uint64 }

func (c *Counter) Inc()          { c.v.Add(1) }
func (c *Counter) Add(n float64) { c.v.Add(uint64(n)) }
func (c *Counter) Value() uint64 { return c.v.Load() }

type Gauge struct{ bits atomic.Uint64 }

func (g *Gauge) Set(n float64) {
	for {
		old := g.bits.Load()
		if g.bits.CompareAndSwap(old, math.Float64bits(n)) {
			return
		}
	}
}
func (g *Gauge) Inc() { g.Add(1) }
func (g *Gauge) Dec() { g.Add(-1) }
func (g *Gauge) Add(n float64) {
	for {
		old := g.bits.Load()
		if g.bits.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+n)) {
			return
		}
	}
}
func (g *Gauge) Value() float64 { return math.Float64frombits(g.bits.Load()) }

type Histogram struct {
	count atomic.Uint64
	mu    sync.Mutex
	sum   float64
}

func (h *Histogram) Observe(n float64) {
	h.count.Add(1)
	h.mu.Lock()
	h.sum += n
	h.mu.Unlock()
}
func (h *Histogram) Count() uint64 { return h.count.Load() }
func (h *Histogram) Sum() float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sum
}

type CounterVec struct {
	mu sync.Mutex
	m  map[string]*Counter
}

func (v *CounterVec) WithLabelValues(labels ...string) *Counter {
	key := ""
	for i, l := range labels {
		if i > 0 {
			key += ","
		}
		key += l
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.m == nil {
		v.m = make(map[string]*Counter)
	}
	c, ok := v.m[key]
	if !ok {
		c = &Counter{}
		v.m[key] = c
	}
	return c
}

type Metrics struct {
	RequestsTotal           *Counter
	RequestDuration         *Histogram
	ActiveConnections       *Gauge
	PoWVerified             *Counter
	P2PConnections          *Gauge
	RateLimitHits           *Counter
	AuthFailures            *Counter
	ActivePeers             *Gauge
	OriginFetches           *Counter
	WebSocketMessages       *Counter
	CircuitBreakerState     *Gauge
	ServerGoroutines        *Gauge
	LoadSheddingRejects     *Counter
	ConsensusBlocks         *Counter
	ConsensusGossipMessages *Counter
	ConsensusPeerScore      *Gauge
	ConsensusDecayedIPs     *Counter
	ConfigReloads           *Counter
	ActivePowChallenges     *Gauge
	RequestBodyBytes        *Histogram
	ResponseBodyBytes       *Histogram
	WebSocketDuration       *Histogram
	PowChallengeDuration    *Histogram
	BotDetected             *Counter
	APIVersionRequests      *CounterVec
	JWTValidationFailures   *CounterVec
}

func NewMetrics() *Metrics {
	return &Metrics{
		RequestsTotal:           &Counter{},
		RequestDuration:         &Histogram{},
		ActiveConnections:       &Gauge{},
		PoWVerified:             &Counter{},
		P2PConnections:          &Gauge{},
		RateLimitHits:           &Counter{},
		AuthFailures:            &Counter{},
		ActivePeers:             &Gauge{},
		OriginFetches:           &Counter{},
		WebSocketMessages:       &Counter{},
		CircuitBreakerState:     &Gauge{},
		ServerGoroutines:        &Gauge{},
		LoadSheddingRejects:     &Counter{},
		ConsensusBlocks:         &Counter{},
		ConsensusGossipMessages: &Counter{},
		ConsensusPeerScore:      &Gauge{},
		ConsensusDecayedIPs:     &Counter{},
		ConfigReloads:           &Counter{},
		ActivePowChallenges:     &Gauge{},
		RequestBodyBytes:        &Histogram{},
		ResponseBodyBytes:       &Histogram{},
		WebSocketDuration:       &Histogram{},
		PowChallengeDuration:    &Histogram{},
		BotDetected:             &Counter{},
		APIVersionRequests:      &CounterVec{},
		JWTValidationFailures:   &CounterVec{},
	}
}

func (m *Metrics) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		m.ActiveConnections.Inc()
		m.RequestsTotal.Inc()
		if r.ContentLength > 0 {
			m.RequestBodyBytes.Observe(float64(r.ContentLength))
		}
		next.ServeHTTP(w, r)
		m.RequestDuration.Observe(time.Since(start).Seconds())
		m.ActiveConnections.Dec()
	})
}

// Snapshot returns every metric as a plain name to value map.
func (m *Metrics) Snapshot() map[string]float64 {
	return map[string]float64{
		"swarm_shield_requests_total":              float64(m.RequestsTotal.Value()),
		"swarm_shield_request_duration_seconds":    m.RequestDuration.Sum(),
		"swarm_shield_active_connections":          m.ActiveConnections.Value(),
		"swarm_shield_pow_verified_total":          float64(m.PoWVerified.Value()),
		"swarm_shield_p2p_connections":             m.P2PConnections.Value(),
		"swarm_shield_rate_limit_hits_total":       float64(m.RateLimitHits.Value()),
		"swarm_shield_auth_failures_total":         float64(m.AuthFailures.Value()),
		"swarm_shield_active_peers":                m.ActivePeers.Value(),
		"swarm_shield_origin_fetches_total":        float64(m.OriginFetches.Value()),
		"swarm_shield_websocket_messages_total":    float64(m.WebSocketMessages.Value()),
		"swarm_shield_circuit_breaker_state":       m.CircuitBreakerState.Value(),
		"swarm_shield_server_goroutines":           m.ServerGoroutines.Value(),
		"swarm_shield_load_shedding_rejects_total": float64(m.LoadSheddingRejects.Value()),
		"swarm_shield_consensus_blocks_total":      float64(m.ConsensusBlocks.Value()),
		"swarm_shield_consensus_gossip_total":      float64(m.ConsensusGossipMessages.Value()),
		"swarm_shield_consensus_peer_score":        m.ConsensusPeerScore.Value(),
		"swarm_shield_config_reloads_total":        float64(m.ConfigReloads.Value()),
		"swarm_shield_active_pow_challenges":       m.ActivePowChallenges.Value(),
		"swarm_shield_bot_detected_total":          float64(m.BotDetected.Value()),
	}
}

// Handler prints the metrics as plain text, one per line.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snap := m.Snapshot()
		names := make([]string, 0, len(snap))
		for name := range snap {
			names = append(names, name)
		}
		sort.Strings(names)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for _, name := range names {
			fmt.Fprintf(w, "%s %g\n", name, snap[name])
		}
	})
}
