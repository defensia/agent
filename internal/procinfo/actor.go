package procinfo

import (
	"strconv"
	"sync"
	"time"
)

// Actor is the process a file write is attributed to.
//
// It travels as a pointer everywhere, and a nil *Actor is the only way this
// code says "nobody knows who wrote this". That matters more than it looks:
// the panel has to be able to tell an unknown writer from root, so an
// unattributed event must reach it with the keys MISSING — not with a pid of 0
// and a user of root that no process on the box ever had. Fields is nil-safe
// for exactly that reason, so a caller cannot invent an actor by forgetting a
// check.
type Actor struct {
	PID     int
	Comm    string
	Exe     string
	Cmdline string
	UID     int // -1 when unknown
}

// FromInfo converts a /proc reading into an actor, or returns nil when the
// reading says nothing worth attributing.
func FromInfo(info Info) *Actor {
	a := &Actor{
		PID:     info.PID,
		Comm:    info.Comm,
		Exe:     info.Exe,
		Cmdline: info.Cmdline,
		UID:     info.UID,
	}
	if !a.known() {
		return nil
	}
	return a
}

// known reports whether the actor carries anything at all. It is deliberately
// not Fields() != nil: Fields resolves a login name, and the write path has no
// business reading /etc/passwd just to decide whether a struct is empty.
func (a *Actor) known() bool {
	if a == nil {
		return false
	}
	return a.PID > 0 || a.Comm != "" || a.Exe != "" || a.Cmdline != "" || a.UID >= 0
}

// Fields renders the actor as event detail keys. A nil actor, or one that
// knows nothing, renders as nil — no keys at all.
func (a *Actor) Fields() map[string]string {
	if a == nil {
		return nil
	}

	f := make(map[string]string, 6)
	if a.PID > 0 {
		f["actor_pid"] = strconv.Itoa(a.PID)
	}
	if a.Comm != "" {
		f["actor_process"] = a.Comm
	}
	if a.Exe != "" {
		f["actor_exe"] = a.Exe
	}
	if a.Cmdline != "" {
		f["actor_cmdline"] = a.Cmdline
	}
	if a.UID >= 0 {
		f["actor_uid"] = strconv.Itoa(a.UID)
		// The name is a separate key, not a substitute for the number: a uid
		// with no passwd entry is a real and interesting answer, and writing
		// the number into actor_user would read as a login name that exists.
		if name := UserName(a.UID); name != "" {
			f["actor_user"] = name
		}
	}

	if len(f) == 0 {
		return nil
	}
	return f
}

// Cache remembers, for a short while, which process last wrote to a path.
//
// It exists because the two halves of the answer arrive from different
// subsystems at different times. fanotify knows WHO wrote a file, in real time
// and only in real time — /proc/<pid> is gone seconds later. The integrity
// monitor knows WHAT changed, with a before and after hash, but it finds out
// on its next pass, up to one interval after the fact. Neither can answer the
// customer's question alone, so the writer is parked here under the path until
// the subsystem that reports the change comes looking for it.
type Cache struct {
	mu     sync.Mutex
	ttl    time.Duration
	max    int
	byPath map[string]cacheEntry
	now    func() time.Time
}

type cacheEntry struct {
	actor *Actor
	at    time.Time
}

// NewCache returns a cache holding at most max paths for ttl each.
func NewCache(ttl time.Duration, max int) *Cache {
	if max < 1 {
		max = 1
	}
	return &Cache{
		ttl:    ttl,
		max:    max,
		byPath: make(map[string]cacheEntry),
		now:    time.Now,
	}
}

// Record parks an actor under a path. A nil actor records nothing: there is
// no such thing as caching "unknown", and writing an empty entry would mask a
// usable answer from an earlier write to the same path.
func (c *Cache) Record(path string, actor *Actor) {
	if c == nil || actor == nil || path == "" {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.byPath) >= c.max {
		c.evictLocked()
	}
	c.byPath[path] = cacheEntry{actor: actor, at: c.now()}
}

// Lookup returns the process that last wrote to a path, or nil if we never
// saw the write or saw it too long ago to still trust the answer.
func (c *Cache) Lookup(path string) *Actor {
	if c == nil {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	e, ok := c.byPath[path]
	if !ok {
		return nil
	}
	if c.now().Sub(e.at) > c.ttl {
		delete(c.byPath, path)
		return nil
	}
	return e.actor
}

// Len is the number of paths currently held.
func (c *Cache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.byPath)
}

// evictLocked makes room. Expired entries go first; if every entry is still
// live — a write storm inside one ttl — the oldest one goes, because the
// subsystem that would have claimed it is the one most likely to have already
// run. Scanning the map is O(max) and only happens when it is full.
func (c *Cache) evictLocked() {
	now := c.now()
	for path, e := range c.byPath {
		if now.Sub(e.at) > c.ttl {
			delete(c.byPath, path)
		}
	}
	if len(c.byPath) < c.max {
		return
	}

	oldestPath := ""
	var oldestAt time.Time
	for path, e := range c.byPath {
		if oldestPath == "" || e.at.Before(oldestAt) {
			oldestPath, oldestAt = path, e.at
		}
	}
	if oldestPath != "" {
		delete(c.byPath, oldestPath)
	}
}
