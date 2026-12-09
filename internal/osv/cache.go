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

// cacheSchema invalidates entries when the stored Vulnerability shape gains
// data that changes reported fields (for example affected ranges, which select
// the right fix version per release line).
const cacheSchema = "v2|"

func (c *FileCache) path(purl string) string {
	sum := sha256.Sum256([]byte(cacheSchema + purl))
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
//
// Entries are written to a temporary file and renamed into place so a shared
// cache can be read by concurrent workers without observing partial JSON. A
// worker may mount the cache read-only; in that case Put fails silently and the
// lookup is simply repeated.
func (c *FileCache) Put(purl string, vulns []Vulnerability) {
	if err := os.MkdirAll(c.Dir, 0o755); err != nil {
		return
	}
	entry := cacheEntry{FetchedAt: c.now().UTC(), Vulns: vulns}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	name := c.path(purl)
	tmp, err := os.CreateTemp(c.Dir, ".osv-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Close(); err != nil {
		return
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return
	}
	if err := os.Rename(tmpName, name); err != nil {
		// Some platforms refuse to replace an existing destination. Removing
		// the old entry only causes a cache miss, never a wrong result.
		_ = os.Remove(name)
		_ = os.Rename(tmpName, name)
	}
}
