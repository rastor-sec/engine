// Package config loads engine configuration from environment variables.
//
// Every setting has a documented default so the engine can run without any
// configuration in development. Configuration is loaded once at startup and is
// immutable for the lifetime of the process.
package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds the engine configuration.
type Config struct {
	// OSVAPIBaseURL is the OSV API endpoint (https://api.osv.dev).
	OSVAPIBaseURL string
	// OSVTimeout bounds a single OSV batch request.
	OSVTimeout time.Duration
	// OSVBatchSize is the number of packages per OSV query batch.
	OSVBatchSize int
	// OSVCacheTTL is how long a vulnerability lookup is served from cache.
	OSVCacheTTL time.Duration
	// OSVCacheDir overrides where OSV lookups are cached. The cache contains
	// only public OSV responses and may be shared between workers. When empty,
	// the engine uses WorkDir/osv-cache.
	OSVCacheDir string

	// GitleaksPath is the path to the Gitleaks binary.
	GitleaksPath string
	// SecretsEnabled toggles secret scanning.
	SecretsEnabled bool
	// ToolTimeout bounds a single external tool execution.
	ToolTimeout time.Duration
	// ScanTimeout bounds a whole scan.
	ScanTimeout time.Duration

	// WorkDir is where ephemeral workspaces are created.
	WorkDir string
	// MaxFileBytes is the maximum size of a single file read during parsing.
	MaxFileBytes int64
	// MaxSourceFiles bounds the number of source files inspected by the
	// reachability analyzer.
	MaxSourceFiles int

	// DatabaseURL is the PostgreSQL connection string for persistence.
	DatabaseURL string
	// APIAddr is the listen address for the HTTP API.
	APIAddr string
	// APIToken, when set, is required as a bearer token for the API.
	APIToken string
	// APIInsecure allows the API to start without a token. It is intended for
	// local development only.
	APIInsecure bool
	// APIScanRoot is the directory tree the API may scan. Requests outside it
	// are rejected.
	APIScanRoot string
	// APIRateLimit is the maximum requests per minute per client IP; zero
	// disables the limiter.
	APIRateLimit int

	// ThreatIntelEnabled toggles EPSS/KEV enrichment.
	ThreatIntelEnabled bool
	// EPSSAPIBaseURL is the FIRST EPSS API base URL.
	EPSSAPIBaseURL string
	// KEVFeedURL is the CISA Known Exploited Vulnerabilities feed URL.
	KEVFeedURL string
	// ThreatIntelTTL is how long threat-intel responses are cached.
	ThreatIntelTTL time.Duration

	// GovulncheckEnabled toggles symbol-level reachability for Go projects.
	GovulncheckEnabled bool
	// GovulncheckPath is the govulncheck binary.
	GovulncheckPath string
	// JSSymbolsEnabled toggles JS/TS symbol usage analysis.
	JSSymbolsEnabled bool
}

// Default returns the default configuration.
func Default() Config {
	return Config{
		OSVAPIBaseURL:  "https://api.osv.dev",
		OSVTimeout:     60 * time.Second,
		OSVBatchSize:   500,
		OSVCacheTTL:    24 * time.Hour,
		GitleaksPath:   "gitleaks",
		SecretsEnabled: true,
		ToolTimeout:    5 * time.Minute,
		ScanTimeout:    15 * time.Minute,
		WorkDir:        "./.rastor-work",
		MaxFileBytes:   20 << 20, // 20 MiB
		MaxSourceFiles: 5000,

		DatabaseURL:  "postgres://appsu@localhost:5432/appsec_engine?sslmode=disable",
		APIAddr:      ":8080",
		APIToken:     "",
		APIInsecure:  false,
		APIScanRoot:  ".",
		APIRateLimit: 60,

		ThreatIntelEnabled: true,
		EPSSAPIBaseURL:     "https://api.first.org/data/v1",
		KEVFeedURL:         "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		ThreatIntelTTL:     24 * time.Hour,

		GovulncheckEnabled: true,
		GovulncheckPath:    "govulncheck",

		JSSymbolsEnabled: true,
	}
}

// Load returns the configuration built from the process environment.
func Load() Config { return LoadFrom(getenv) }

// LoadFrom builds a configuration from a lookup function, which makes the
// loader testable without mutating the process environment.
func LoadFrom(getenv func(string) string) Config {
	cfg := Default()
	if v := getenv("OSV_API_BASE_URL"); v != "" {
		cfg.OSVAPIBaseURL = v
	}
	cfg.OSVTimeout = duration(getenv("OSV_TIMEOUT"), cfg.OSVTimeout)
	cfg.OSVBatchSize = positiveInt(getenv("OSV_BATCH_SIZE"), cfg.OSVBatchSize)
	cfg.OSVCacheTTL = duration(getenv("OSV_CACHE_TTL"), cfg.OSVCacheTTL)
	if v := getenv("OSV_CACHE_DIR"); v != "" {
		cfg.OSVCacheDir = v
	}
	if v := getenv("GITLEAKS_PATH"); v != "" {
		cfg.GitleaksPath = v
	}
	if v := getenv("SECRETS_ENABLED"); v != "" {
		cfg.SecretsEnabled = v != "false"
	}
	cfg.ToolTimeout = duration(getenv("TOOL_TIMEOUT"), cfg.ToolTimeout)
	cfg.ScanTimeout = duration(getenv("SCAN_TIMEOUT"), cfg.ScanTimeout)
	if v := getenv("RASTOR_WORK_DIR"); v != "" {
		cfg.WorkDir = v
	}
	cfg.MaxFileBytes = positiveInt64(getenv("MAX_FILE_BYTES"), cfg.MaxFileBytes)
	cfg.MaxSourceFiles = positiveInt(getenv("MAX_SOURCE_FILES"), cfg.MaxSourceFiles)
	if v := getenv("RASTOR_DATABASE_URL"); v != "" {
		cfg.DatabaseURL = v
	}
	if v := getenv("RASTOR_API_ADDR"); v != "" {
		cfg.APIAddr = v
	}
	if v := getenv("RASTOR_API_TOKEN"); v != "" {
		cfg.APIToken = v
	}
	if v := getenv("RASTOR_API_INSECURE"); v != "" {
		cfg.APIInsecure = v != "false"
	}
	if v := getenv("RASTOR_SCAN_ROOT"); v != "" {
		cfg.APIScanRoot = v
	}
	cfg.APIRateLimit = nonNegativeInt(getenv("RASTOR_API_RATE_LIMIT"), cfg.APIRateLimit)
	if v := getenv("THREAT_INTEL_ENABLED"); v != "" {
		cfg.ThreatIntelEnabled = v != "false"
	}
	if v := getenv("EPSS_API_BASE_URL"); v != "" {
		cfg.EPSSAPIBaseURL = strings.TrimRight(v, "/")
	}
	if v := getenv("KEV_FEED_URL"); v != "" {
		cfg.KEVFeedURL = v
	}
	cfg.ThreatIntelTTL = duration(getenv("THREAT_INTEL_TTL"), cfg.ThreatIntelTTL)
	if v := getenv("GOVULNCHECK_ENABLED"); v != "" {
		cfg.GovulncheckEnabled = v != "false"
	}
	if v := getenv("GOVULNCHECK_PATH"); v != "" {
		cfg.GovulncheckPath = v
	}
	if v := getenv("JS_SYMBOLS_ENABLED"); v != "" {
		cfg.JSSymbolsEnabled = v != "false"
	}
	return cfg
}

func getenv(key string) string { return os.Getenv(key) }

func duration(raw string, def time.Duration) time.Duration {
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

func positiveInt(raw string, def int) int {
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func nonNegativeInt(raw string, def int) int {
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return def
	}
	return n
}

func positiveInt64(raw string, def int64) int64 {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return def
	}
	return n
}
