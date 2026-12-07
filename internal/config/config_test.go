package config

import (
	"testing"
	"time"
)

func TestLoadFromDefaults(t *testing.T) {
	cfg := LoadFrom(func(string) string { return "" })
	def := Default()
	if cfg != def {
		t.Fatalf("empty environment must yield defaults:\n got %+v\nwant %+v", cfg, def)
	}
}

func TestLoadFromOverrides(t *testing.T) {
	env := map[string]string{
		"OSV_API_BASE_URL":      "http://localhost:9000",
		"OSV_TIMEOUT":           "10s",
		"OSV_BATCH_SIZE":        "50",
		"OSV_CACHE_DIR":         "/var/cache/rastor/osv",
		"GITLEAKS_PATH":         "/usr/local/bin/gitleaks",
		"TOOL_TIMEOUT":          "1m",
		"SCAN_TIMEOUT":          "5m",
		"RASTOR_WORK_DIR":       "/tmp/work",
		"MAX_FILE_BYTES":        "1024",
		"MAX_SOURCE_FILES":      "100",
		"RASTOR_API_TOKEN":      "secret",
		"RASTOR_API_INSECURE":   "true",
		"RASTOR_SCAN_ROOT":      "/srv/repos",
		"RASTOR_API_RATE_LIMIT": "15",
	}
	cfg := LoadFrom(func(k string) string { return env[k] })
	if cfg.OSVAPIBaseURL != "http://localhost:9000" {
		t.Errorf("OSVAPIBaseURL = %q", cfg.OSVAPIBaseURL)
	}
	if cfg.OSVTimeout != 10*time.Second {
		t.Errorf("OSVTimeout = %v", cfg.OSVTimeout)
	}
	if cfg.OSVBatchSize != 50 {
		t.Errorf("OSVBatchSize = %d", cfg.OSVBatchSize)
	}
	if cfg.OSVCacheDir != "/var/cache/rastor/osv" {
		t.Errorf("OSVCacheDir = %q", cfg.OSVCacheDir)
	}
	if cfg.GitleaksPath != "/usr/local/bin/gitleaks" {
		t.Errorf("GitleaksPath = %q", cfg.GitleaksPath)
	}
	if cfg.ScanTimeout != 5*time.Minute {
		t.Errorf("ScanTimeout = %v", cfg.ScanTimeout)
	}
	if cfg.WorkDir != "/tmp/work" {
		t.Errorf("WorkDir = %q", cfg.WorkDir)
	}
	if cfg.MaxFileBytes != 1024 {
		t.Errorf("MaxFileBytes = %d", cfg.MaxFileBytes)
	}
	if cfg.MaxSourceFiles != 100 {
		t.Errorf("MaxSourceFiles = %d", cfg.MaxSourceFiles)
	}
	if cfg.APIToken != "secret" || !cfg.APIInsecure || cfg.APIScanRoot != "/srv/repos" || cfg.APIRateLimit != 15 {
		t.Errorf("API config = %+v", cfg)
	}
}

func TestLoadFromInvalidValuesFallBack(t *testing.T) {
	env := map[string]string{
		"OSV_TIMEOUT":           "not-a-duration",
		"OSV_BATCH_SIZE":        "-5",
		"MAX_FILE_BYTES":        "abc",
		"RASTOR_API_RATE_LIMIT": "-1",
	}
	cfg := LoadFrom(func(k string) string { return env[k] })
	def := Default()
	if cfg.OSVTimeout != def.OSVTimeout {
		t.Errorf("invalid duration must fall back to default")
	}
	if cfg.OSVBatchSize != def.OSVBatchSize {
		t.Errorf("non-positive batch size must fall back to default")
	}
	if cfg.MaxFileBytes != def.MaxFileBytes {
		t.Errorf("invalid int64 must fall back to default")
	}
	if cfg.APIRateLimit != def.APIRateLimit {
		t.Errorf("negative rate limit must fall back to default")
	}
}
