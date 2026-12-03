package osv

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// Cache stores vulnerability lookups between scans.
type Cache interface {
	Get(purl string) ([]Vulnerability, bool)
	Put(purl string, vulns []Vulnerability)
}

// FileCache persists vulnerability lookups as JSON files.
//
// The cache is advisory: unreadable or expired entries are treated as misses,
// so a corrupted cache degrades performance but never correctness.
type FileCache struct {
	Dir string
	TTL time.Duration
	// now is injectable for tests.
	now func() time.Time
}

// NewFileCache creates a cache rooted at dir with the given TTL.
func NewFileCache(dir string, ttl time.Duration) *FileCache {
	return &FileCache{Dir: dir, TTL: ttl, now: time.Now}
}

type cacheEntry struct {
	FetchedAt time.Time       `json:"fetched_at"`
	Vulns     []Vulnerability `json:"vulns"`
}

func (c *FileCache) path(purl string) string {
	sum := sha256.Sum256([]byte(purl))
	return filepath.Join(c.Dir, hex.EncodeToString(sum[:16])+".json")
}

// Get returns a cached lookup when present and fresh.
func (c *FileCache) Get(purl string) ([]Vulnerability, bool) {
	data, err := os.ReadFile(c.path(purl))
	if err != nil {
		return nil, false
	}
	var entry cacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return nil, false
	}
	if c.TTL > 0 && c.now().Sub(entry.FetchedAt) > c.TTL {
		return nil, false
	}
	return entry.Vulns, true
}

// Put stores a lookup. Write failures are ignored: the cache is advisory.
func (c *FileCache) Put(purl string, vulns []Vulnerability) {
	if err := os.MkdirAll(c.Dir, 0o755); err != nil {
		return
	}
	entry := cacheEntry{FetchedAt: c.now().UTC(), Vulns: vulns}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_ = os.WriteFile(c.path(purl), data, 0o644)
}
