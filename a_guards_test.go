package s3

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	filesystem "github.com/go-filesystems/interface"
)

// safely runs fn and reports a panic as a failure of the named guard. The
// guards below protect a nil dereference: without a recover the only witness
// to their removal would be a crash of the whole test binary.
func safely(t *testing.T, name string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panicked: %v", name, r)
		}
	}()
	fn()
}

func TestGuards_RefuseInsteadOfCrashing(t *testing.T) {
	srv := listServer(t)
	st := srv.store

	safely(t, "parseCredential", func() {
		for _, v := range []string{"", "a", "a/b/c/d", "k/20260101/r/s", "k/20260101/r/s/aws4_requesT", "k/20260101/r/s/aws4_request/x"} {
			if _, ok := parseCredential(v); ok {
				t.Errorf("parseCredential(%q) accepted", v)
			}
		}
		if _, ok := parseCredential("k/20260101/r/s/aws4_request"); !ok {
			t.Error("parseCredential refused a well-formed scope")
		}
	})

	safely(t, "head", func() {
		if _, err := st.head("lst", "missing", 100); err == nil {
			t.Error("head of a missing key")
		}
	})

	safely(t, "get open error", func() {
		fb := &faultFS{Filesystem: st.fsys, errs: map[string]error{}}
		bad := store{fsys: openerFS{faultFS: fb, err: errBoom}, etags: newETagCache()}
		if _, _, _, err := bad.get("lst", "b", 100); !errors.Is(err, errBoom) {
			t.Errorf("get: %v", err)
		}
		if _, _, _, err := st.get("lst", "missing", 100); err == nil {
			t.Error("get of a missing key")
		}
	})

	safely(t, "remove stat error", func() {
		fst := faulty(listServer(t), map[string]error{"Stat /lst/b": errBoom})
		if err := fst.remove("lst", "b"); !errors.Is(err, errBoom) {
			t.Errorf("remove: %v", err)
		}
	})

	safely(t, "notExist", func() {
		if notExist(nil) {
			t.Error("nil is not a missing file")
		}
	})

	safely(t, "decodeToken", func() {
		for _, tok := range []string{"", "!!!", "AA", strings.Repeat("A", maxTokenBytes+1), strings.Repeat("a", maxTokenBytes)} {
			if _, ok := decodeToken(tok); ok {
				t.Errorf("decodeToken(%q) accepted", tok)
			}
		}
	})

	safely(t, "walker prefix", func() {
		res := walk(t, srv, "z/", "", listPos{}, 100)
		if got := keysOf(res); got != "z/1,z/2,z/sub/3|" {
			t.Errorf("prefix z/: %s", got)
		}
	})

	safely(t, "etagFor open error", func() {
		fst := faulty(listServer(t), map[string]error{"Stat /lst/b": errBoom})
		if _, ok := fst.etagFor("/lst/b", 1, st.modTimeOf("/lst/b"), 100); ok {
			t.Error("an unreadable object got an ETag")
		}
		if _, _, err := fst.open("/lst/b", 100); err == nil {
			t.Error("open with a Stat error")
		}
	})

	safely(t, "GET missing key", func() {
		w := do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/lst/missing"))
		wantErr(t, "GET", w, errNoSuchKey)
	})

	safely(t, "parseRange", func() {
		if _, _, ok := parseRange("bytes=3", 10); ok {
			t.Error("bytes=3 accepted")
		}
	})
}

var _ filesystem.Filesystem
