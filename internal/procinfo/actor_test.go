package procinfo

import (
	"os"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestFieldsNilActor(t *testing.T) {
	var a *Actor
	if got := a.Fields(); got != nil {
		t.Errorf("Fields() on nil actor = %v, want nil", got)
	}
}

func TestFieldsOmitsWhatItDoesNotKnow(t *testing.T) {
	// The whole point. A pid of 0 and a uid of -1 are "we do not know", and
	// the panel has to be able to tell that apart from "root did it".
	a := &Actor{PID: 0, UID: -1}
	if got := a.Fields(); got != nil {
		t.Fatalf("Fields() = %v, want nil for an actor that knows nothing", got)
	}

	a = &Actor{PID: 0, UID: -1, Comm: "php-fpm"}
	got := a.Fields()
	if got["actor_process"] != "php-fpm" {
		t.Errorf("actor_process = %q", got["actor_process"])
	}
	for _, key := range []string{"actor_pid", "actor_uid", "actor_user", "actor_exe", "actor_cmdline"} {
		if _, present := got[key]; present {
			t.Errorf("%s present as %q when it is not known", key, got[key])
		}
	}
}

func TestFieldsRootIsNotUnknown(t *testing.T) {
	// uid 0 is a real answer and must be reported as one.
	got := (&Actor{PID: 1, UID: 0, Comm: "systemd"}).Fields()
	if got["actor_uid"] != "0" {
		t.Errorf("actor_uid = %q, want 0", got["actor_uid"])
	}
	if got["actor_pid"] != "1" {
		t.Errorf("actor_pid = %q, want 1", got["actor_pid"])
	}
}

func TestFieldsResolvesOurOwnUser(t *testing.T) {
	uid := os.Getuid()
	if uid < 0 {
		t.Skip("no uid on this platform")
	}

	got := (&Actor{PID: os.Getpid(), UID: uid}).Fields()
	if got["actor_uid"] != strconv.Itoa(uid) {
		t.Errorf("actor_uid = %q, want %d", got["actor_uid"], uid)
	}
	// actor_user is best-effort: a uid with no passwd entry is a real and
	// interesting answer, so its absence is not a failure. When it is there it
	// has to be a name, never the number restated.
	if name, ok := got["actor_user"]; ok && name == strconv.Itoa(uid) {
		t.Errorf("actor_user = %q — that is the uid, not a login name", name)
	}
}

func TestFromInfoRejectsNothing(t *testing.T) {
	if a := FromInfo(Info{UID: -1}); a != nil {
		t.Errorf("FromInfo of an empty reading = %+v, want nil", a)
	}
	if a := FromInfo(Info{PID: 10, UID: -1}); a == nil || a.PID != 10 {
		t.Errorf("FromInfo dropped a usable pid: %+v", a)
	}
}

func TestCacheRecordAndLookup(t *testing.T) {
	c := NewCache(time.Minute, 8)

	if got := c.Lookup("/var/www/a/.env"); got != nil {
		t.Errorf("Lookup before any write = %+v, want nil", got)
	}

	want := &Actor{PID: 42, UID: 33, Comm: "php-fpm"}
	c.Record("/var/www/a/.env", want)

	got := c.Lookup("/var/www/a/.env")
	if got == nil || *got != *want {
		t.Fatalf("Lookup = %+v, want %+v", got, want)
	}
	if c.Lookup("/var/www/a/.htaccess") != nil {
		t.Error("one path's writer answered for another")
	}
}

func TestCacheRefusesToRecordUnknown(t *testing.T) {
	c := NewCache(time.Minute, 8)
	c.Record("/var/www/a/.env", &Actor{PID: 42, UID: -1})
	c.Record("/var/www/a/.env", nil)

	// Recording "unknown" must not erase what we did manage to learn from an
	// earlier write to the same path.
	if got := c.Lookup("/var/www/a/.env"); got == nil || got.PID != 42 {
		t.Errorf("Lookup = %+v, want the pid recorded before the nil", got)
	}
}

func TestCacheExpires(t *testing.T) {
	c := NewCache(15*time.Minute, 8)
	now := time.Now()
	c.now = func() time.Time { return now }

	c.Record("/var/www/a/.env", &Actor{PID: 42, UID: -1})

	// The integrity monitor runs every 5 minutes, so an answer has to still be
	// there well after the write.
	now = now.Add(14 * time.Minute)
	if c.Lookup("/var/www/a/.env") == nil {
		t.Error("writer forgotten before the integrity monitor could ask")
	}

	now = now.Add(2 * time.Minute)
	if got := c.Lookup("/var/www/a/.env"); got != nil {
		t.Errorf("Lookup after the ttl = %+v, want nil", got)
	}
	if c.Len() != 0 {
		t.Errorf("expired entry still held: len = %d", c.Len())
	}
}

func TestCacheStaysBounded(t *testing.T) {
	const max = 16
	c := NewCache(time.Minute, max)
	now := time.Now()
	c.now = func() time.Time { return now }

	for i := 0; i < max*4; i++ {
		c.Record("/var/www/a/file"+strconv.Itoa(i)+".php", &Actor{PID: i + 1, UID: -1})
		now = now.Add(time.Second)
	}

	if c.Len() > max {
		t.Errorf("len = %d, want at most %d", c.Len(), max)
	}
	// The newest write is the one most likely still to be claimed.
	if c.Lookup("/var/www/a/file"+strconv.Itoa(max*4-1)+".php") == nil {
		t.Error("eviction dropped the most recent writer")
	}
}

func TestCacheNilReceiver(t *testing.T) {
	var c *Cache
	c.Record("/var/www/a/.env", &Actor{PID: 1, UID: 0})
	if c.Lookup("/var/www/a/.env") != nil || c.Len() != 0 {
		t.Error("nil cache answered")
	}
}

func TestCacheConcurrent(t *testing.T) {
	c := NewCache(time.Minute, 64)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				path := "/var/www/a/f" + strconv.Itoa((i*200+j)%128) + ".php"
				c.Record(path, &Actor{PID: j + 1, UID: i})
				c.Lookup(path)
				c.Len()
			}
		}(i)
	}
	wg.Wait()
}

func TestUserNameCaches(t *testing.T) {
	uid := os.Getuid()
	first := UserName(uid)
	if second := UserName(uid); second != first {
		t.Errorf("UserName(%d) = %q then %q", uid, first, second)
	}
	if got := UserName(-1); got != "" {
		t.Errorf("UserName(-1) = %q, want empty", got)
	}
}
