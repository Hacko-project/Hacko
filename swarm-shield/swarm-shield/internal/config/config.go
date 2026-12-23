package config

import (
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
	TLS       TLSConfig
	Features  FeatureFlags
	Load      LoadConfig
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



func Load() *Config {
	return &Config{
		Server: ServerConfig{
			Host:              getEnv("HOST", "0.0.0.0"),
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
