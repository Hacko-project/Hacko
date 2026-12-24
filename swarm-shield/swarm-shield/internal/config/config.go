package config

import (
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Server    ServerConfig
	Auth      AuthConfig
	CORS      CORSConfig
	WebSocket WebSocketConfig
	RateLimit RateLimitConfig
	Metrics   MetricsConfig
	TLS       TLSConfig
	Features  FeatureFlags
	Load      LoadConfig
	Consensus ConsensusConfig
	// HackoSecret guards the /api/hacko/* endpoints Hacko uses
	// to report abuse and read the blocked list. Empty means
	// those endpoints only answer on loopback.
	HackoSecret string
}

type ServerConfig struct {
	Host              string
	Port              string
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	MaxRequestSize    int64
	RequestTimeout    time.Duration
	TrustedProxies    []string
	ReadHeaderTimeout time.Duration
}

type AuthConfig struct {
	JWTSecret       string
	JWTExpiry       time.Duration
	Issuer          string
	Audience        string
	APIKeyRateLimit int
	EnableMTLS      bool
	MTLS            certConfig
}

type certConfig struct {
	CertFile string
	KeyFile  string
	CAFile   string
}

type CORSConfig struct {
	AllowedOrigins []string
}

type WebSocketConfig struct {
	AllowedOrigins []string
}

type RateLimitConfig struct {
	Enabled           bool
	RequestsPerMinute int
	BurstSize         int
	TTL               time.Duration
	MaxKeys           int
	KeyPrefix         string
}

type MetricsConfig struct {
	Enabled bool
	Path    string
}

type TLSConfig struct {
	Enabled  bool
	CertFile string
	KeyFile  string
}

type FeatureFlags struct {
	EnableP2P       bool
	EnablePoW       bool
	EnableWebSocket bool
	EnableAuditLog  bool
	EnableMetrics   bool
}

type LoadConfig struct {
	Enabled              bool
	FailureThreshold     int
	SuccessThreshold     int
	Cooldown             time.Duration
	RequestTimeout       time.Duration
	MaxActiveConns       int
	MaxActiveConnections int
	GoroutineLimit       int
	GoroutineWarn        int
}

// ConsensusConfig is the swarm reputation and gossip settings.
// On by default, no setup: with no secret set, main makes one
// for the run. Peers is an optional comma list for more than
// one server: id@http://host:port,id2@http://host2:port
type ConsensusConfig struct {
	Enabled bool
	Secret  string
	Peers   string
	// PeerID names this server in gossip updates. Optional:
	// a random one is made per run. Set it (and use it as
	// the id in other servers' CONSENSUS_PEERS) so peers
	// can match updates to the peer they configured.
	PeerID              string
	Threshold           float64
	DecayInterval       time.Duration
	DecayRate           float64
	GossipInterval      time.Duration
	MaxScore            float64
	MinScore            float64
	PeerTimeout         time.Duration
	AntiEntropyInterval time.Duration
	MaxReputations      int
	MaxPeers            int
}

func (c *ConsensusConfig) Normalize() {
	if c.Threshold == 0 {
		c.Threshold = 0.75
	}
	if c.DecayInterval <= 0 {
		c.DecayInterval = 5 * time.Minute
	}
	if c.DecayRate == 0 {
		c.DecayRate = 0.95
	}
	if c.GossipInterval <= 0 {
		c.GossipInterval = 2 * time.Second
	}
	if c.MaxScore == 0 {
		c.MaxScore = 1.0
	}
	if c.PeerTimeout <= 0 {
		c.PeerTimeout = 30 * time.Second
	}
	if c.AntiEntropyInterval <= 0 {
		c.AntiEntropyInterval = 30 * time.Second
	}
	if c.MaxReputations <= 0 {
		c.MaxReputations = 100_000
	}
	if c.MaxPeers <= 0 {
		c.MaxPeers = 1000
	}
	// Reject NaN, Inf and out of range values from env. A bad
	// threshold must never block everyone or nobody forever.
	if math.IsNaN(c.Threshold) || math.IsInf(c.Threshold, 0) ||
		c.Threshold <= 0 || c.Threshold >= 1 {
		c.Threshold = 0.75
	}
	if math.IsNaN(c.DecayRate) || math.IsInf(c.DecayRate, 0) ||
		c.DecayRate <= 0 || c.DecayRate >= 1 {
		c.DecayRate = 0.95
	}
	if math.IsNaN(c.MaxScore) || math.IsInf(c.MaxScore, 0) || c.MaxScore <= 0 {
		c.MaxScore = 1.0
	}
	if math.IsNaN(c.MinScore) || math.IsInf(c.MinScore, 0) ||
		c.MinScore < 0 || c.MinScore >= c.MaxScore {
		c.MinScore = 0
	}
	if c.MaxReputations > 1000000 {
		c.MaxReputations = 1000000
	}
}

func Load() *Config {
	return &Config{
		Server: ServerConfig{
			Host:              getEnv("HOST", "127.0.0.1"),
			Port:              getEnv("PORT", "8080"),
			ReadTimeout:       getDurationEnv("READ_TIMEOUT", 5*time.Second),
			WriteTimeout:      getDurationEnv("WRITE_TIMEOUT", 10*time.Second),
			IdleTimeout:       getDurationEnv("IDLE_TIMEOUT", 30*time.Second),
			MaxRequestSize:    getInt64Env("MAX_REQUEST_SIZE", 1<<20),
			RequestTimeout:    getDurationEnv("REQUEST_TIMEOUT", 15*time.Second),
			TrustedProxies:    getStringSliceEnv("TRUSTED_PROXIES", []string{"127.0.0.1", "::1"}),
			ReadHeaderTimeout: getDurationEnv("READ_HEADER_TIMEOUT", 2*time.Second),
		},
		Auth: AuthConfig{
			JWTSecret:       os.Getenv("JWT_SECRET"),
			JWTExpiry:       getDurationEnv("JWT_EXPIRY", 24*time.Hour),
			Issuer:          getEnv("JWT_ISSUER", "swarm-shield"),
			Audience:        getEnv("JWT_AUDIENCE", "swarm-shield-api"),
			APIKeyRateLimit: getIntEnv("API_KEY_RATE_LIMIT", 100),
			EnableMTLS:      getBoolEnv("ENABLE_MTLS", false),
			MTLS: certConfig{
				CertFile: getEnv("MTLS_CERT_FILE", "/etc/certs/tls.crt"),
				KeyFile:  getEnv("MTLS_KEY_FILE", "/etc/certs/tls.key"),
				CAFile:   getEnv("MTLS_CA_FILE", "/etc/certs/ca.crt"),
			},
		},
		CORS: CORSConfig{
			AllowedOrigins: getStringSliceEnv("CORS_ALLOWED_ORIGINS", []string{"*"}),
		},
		WebSocket: WebSocketConfig{
			AllowedOrigins: getStringSliceEnv("WS_ALLOWED_ORIGINS", []string{"*"}),
		},
		Metrics: MetricsConfig{
			Enabled: getBoolEnv("METRICS_ENABLED", true),
			Path:    getEnv("METRICS_PATH", "/metrics"),
		},
		RateLimit: RateLimitConfig{
			Enabled:           getBoolEnv("RATE_LIMIT_ENABLED", true),
			RequestsPerMinute: getIntEnv("RATE_LIMIT_RPM", 120),
			BurstSize:         getIntEnv("RATE_LIMIT_BURST", 20),
			TTL:               getDurationEnv("RATE_LIMIT_TTL", 1*time.Minute),
			MaxKeys:           getIntEnv("RATE_LIMIT_MAX_KEYS", 100000),
			KeyPrefix:         getEnv("RATE_LIMIT_KEY_PREFIX", ""),
		},
		TLS: TLSConfig{
			Enabled:  getBoolEnv("TLS_ENABLED", false),
			CertFile: getEnv("TLS_CERT_FILE", "/etc/ssl/certs/tls.crt"),
			KeyFile:  getEnv("TLS_KEY_FILE", "/etc/ssl/private/tls.key"),
		},
		Features: FeatureFlags{
			EnableP2P:       getBoolEnv("FEATURE_P2P", true),
			EnablePoW:       getBoolEnv("FEATURE_POW", true),
			EnableWebSocket: getBoolEnv("FEATURE_WEBSOCKET", true),
			EnableAuditLog:  getBoolEnv("FEATURE_AUDIT_LOG", true),
			EnableMetrics:   getBoolEnv("FEATURE_METRICS", true),
		},
		Load: LoadConfig{
			Enabled:              getBoolEnv("LOAD_PROTECTION_ENABLED", true),
			FailureThreshold:     getIntEnv("LOAD_CIRCUIT_FAILURE_THRESHOLD", 5),
			SuccessThreshold:     getIntEnv("LOAD_CIRCUIT_SUCCESS_THRESHOLD", 2),
			Cooldown:             getDurationEnv("LOAD_CIRCUIT_COOLDOWN", 5*time.Second),
			RequestTimeout:       getDurationEnv("LOAD_REQUEST_TIMEOUT", 500*time.Millisecond),
			MaxActiveConns:       getIntEnv("LOAD_MAX_ACTIVE_CONNECTIONS", 10000),
			MaxActiveConnections: getIntEnv("LOAD_MAX_ACTIVE_CONNECTIONS", 10000),
			GoroutineLimit:       getIntEnv("LOAD_GOROUTINE_LIMIT", 50000),
			GoroutineWarn:        getIntEnv("LOAD_GOROUTINE_WARN", 20000),
		},
		HackoSecret: getEnv("HACKO_SHIELD_SECRET", os.Getenv("HACKO_SWARM_SHIELD_SECRET")),
		Consensus: ConsensusConfig{
			Enabled:             getBoolEnv("CONSENSUS_ENABLED", true),
			Secret:              os.Getenv("CONSENSUS_SECRET"),
			Peers:               os.Getenv("CONSENSUS_PEERS"),
			PeerID:              os.Getenv("CONSENSUS_PEER_ID"),
			Threshold:           getFloat64Env("CONSENSUS_THRESHOLD", 0.75),
			DecayInterval:       getDurationEnv("CONSENSUS_DECAY_INTERVAL", 5*time.Minute),
			DecayRate:           getFloat64Env("CONSENSUS_DECAY_RATE", 0.95),
			GossipInterval:      getDurationEnv("CONSENSUS_GOSSIP_INTERVAL", 2*time.Second),
			MaxScore:            getFloat64Env("CONSENSUS_MAX_SCORE", 1.0),
			MinScore:            getFloat64Env("CONSENSUS_MIN_SCORE", 0.0),
			PeerTimeout:         getDurationEnv("CONSENSUS_PEER_TIMEOUT", 30*time.Second),
			AntiEntropyInterval: getDurationEnv("CONSENSUS_ANTI_ENTROPY_INTERVAL", 30*time.Second),
			MaxReputations:      getIntEnv("CONSENSUS_MAX_REPUTATIONS", 100000),
			MaxPeers:            getIntEnv("CONSENSUS_MAX_PEERS", 1000),
		},
	}
}

func (c *Config) Addr() string {
	return c.Server.Host + ":" + c.Server.Port
}

func getEnv(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

func getIntEnv(key string, defaultVal int) int {
	if val := os.Getenv(key); val != "" {
		if i, err := strconv.Atoi(val); err == nil {
			return i
		}
	}
	return defaultVal
}

func getInt64Env(key string, defaultVal int64) int64 {
	if val := os.Getenv(key); val != "" {
		if i, err := strconv.ParseInt(val, 10, 64); err == nil {
			return i
		}
	}
	return defaultVal
}

func getFloat64Env(key string, defaultVal float64) float64 {
	if val := os.Getenv(key); val != "" {
		if f, err := strconv.ParseFloat(val, 64); err == nil {
			return f
		}
	}
	return defaultVal
}

func getBoolEnv(key string, defaultVal bool) bool {
	if val := os.Getenv(key); val != "" {
		if b, err := strconv.ParseBool(val); err == nil {
			return b
		}
	}
	return defaultVal
}

func getDurationEnv(key string, defaultVal time.Duration) time.Duration {
	if val := os.Getenv(key); val != "" {
		if d, err := time.ParseDuration(val); err == nil {
			return d
		}
	}
	return defaultVal
}

func getStringSliceEnv(key string, defaultVal []string) []string {
	if val := os.Getenv(key); val != "" {
		return strings.Split(val, ",")
	}
	return defaultVal
}
