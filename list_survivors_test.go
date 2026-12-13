package s3

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestListPos_Skips(t *testing.T) {
	cases := []struct {
		p    listPos
		key  string
		want bool
	}{
		{listPos{}, "a", false},
		{listPos{lb: "b"}, "a", false}, // not set: nothing is skipped
		{listPos{lb: "b", set: true}, "a", true},
		{listPos{lb: "b", set: true}, "b", true},
		{listPos{lb: "b", set: true}, "c", false},
		{listPos{lb: "b", set: true}, "b/x", false}, // not a group: children follow
		{listPos{lb: "b/", group: true, set: true}, "b/x", true},
		{listPos{lb: "b/", group: true, set: true}, "b0", false},
		{listPos{lb: "b/", group: true}, "b/x", false},
	}
	for _, c := range cases {
		if got := c.p.skips(c.key); got != c.want {
			t.Errorf("%+v skips %q = %v, want %v", c.p, c.key, got, c.want)
		}
	}
}

func TestListPos_SkipsTree(t *testing.T) {
	cases := []struct {
		p    listPos
		dir  string
		want bool
	}{
		{listPos{lb: "z"}, "a/", false}, // not set
		{listPos{lb: "z", group: true}, "z/", false},
		{listPos{lb: "b/", group: true, set: true}, "b/c/", true},
		{listPos{lb: "b/", group: true, set: true}, "c/", false},
		{listPos{lb: "b", set: true}, "a/", true},
		{listPos{lb: "b", set: true}, "c/", false},
		{listPos{lb: "b", set: true}, "b/", false},                 // not after: "b" is a file before "b/"
		{listPos{lb: "a/x", set: true}, "a/", false},               // the position is inside the tree
		{listPos{lb: "a/x/y", set: true}, "a/x/", false},           // deeper still
		{listPos{lb: "a/x/y", set: true}, "a/w/", true},            // sorts before the position
		{listPos{lb: "a/x", group: true, set: true}, "a/w/", true}, // group, dir not under it, but sorts before
	}
	for _, c := range cases {
		if got := c.p.skipsTree(c.dir); got != c.want {
			t.Errorf("%+v skipsTree %q = %v, want %v", c.p, c.dir, got, c.want)
		}
	}
}

func TestToken_RoundTripAndBounds(t *testing.T) {
	for _, p := range []listPos{
		{lb: "a/b", set: true},
		{lb: "a/", group: true, set: true},
		{lb: "", set: true},
		{lb: strings.Repeat("k", maxKeyBytes), set: true},
	} {
		got, ok := decodeToken(encodeToken(p))
		if !ok || got != p {
			t.Errorf("round trip of %+v: %+v %v", p, got, ok)
		}
	}
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	bad := map[string]string{
		"empty":         "",
		"not base64":    "!!!",
		"no bytes":      "=",
		"unknown kind":  enc("xabc"),
		"key too long":  enc("k" + strings.Repeat("k", maxKeyBytes+1)),
		"token too big": strings.Repeat("A", maxTokenBytes+1),
	}
	for name, tok := range bad {
		if _, ok := decodeToken(tok); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	// The limits are inclusive.
	if _, ok := decodeToken(enc("k" + strings.Repeat("k", maxKeyBytes))); !ok {
		t.Error("a token for a maximal key is refused")
	}
	if p, ok := decodeToken(enc("p")); !ok || !p.group || p.lb != "" {
		t.Errorf("bare group token: %+v %v", p, ok)
	}
	if p, ok := decodeToken(enc("k")); !ok || p.group || !p.set {
		t.Errorf("bare key token: %+v %v", p, ok)
	}
	// A token of exactly maxTokenBytes characters that is valid base64 but
	// decodes to more than a key can hold is refused by the decoded bound.
	if _, ok := decodeToken(strings.Repeat("a", maxTokenBytes)); ok {
		t.Error("an oversized decoded token was accepted")
	}
}

// walk runs the walker directly, so that each guard is held by its own result.
func walk(t *testing.T, srv *Server, prefix, delim string, from listPos, max int) listResult {
	t.Helper()
	w := &walker{s: srv.store, bkt: "lst", prefix: prefix, delim: delim, from: from, max: max}
	res, err := w.run()
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func keysOf(r listResult) string {
	var ks []string
	for _, o := range r.contents {
		ks = append(ks, o.key)
	}
	return strings.Join(ks, ",") + "|" + strings.Join(r.prefixes, ",")
}

func TestWalker_ExactShapes(t *testing.T) {
	srv := listServer(t)
	// listKeys: a-b a.txt a/x a/y/z b c/d/e/f c/d/g c0 z/1 z/2 z/sub/3
	cases := []struct {
		name          string
		prefix, delim string
		from          listPos
		max           int
		want          string
		trunc         bool
	}{
		{"all", "", "", listPos{}, 99, "a-b,a.txt,a/x,a/y/z,b,c/d/e/f,c/d/g,c0,z/1,z/2,z/sub/3|", false},
		{"max zero", "", "", listPos{}, 0, "|", false},
		{"first", "", "", listPos{}, 1, "a-b|", true},
		{"slash", "", "/", listPos{}, 99, "a-b,a.txt,b,c0|a/,c/,z/", false},
		{"slash trunc in dir", "", "/", listPos{}, 3, "a-b,a.txt|a/", true},
		{"prefix dir", "c/d/", "/", listPos{}, 99, "c/d/g|c/d/e/", false},
		{"prefix partial", "c/d", "", listPos{}, 99, "c/d/e/f,c/d/g|", false},
		{"prefix none", "q", "", listPos{}, 99, "|", false},
		{"prefix before all", "0", "", listPos{}, 99, "|", false},
		{"after key", "", "", listPos{lb: "b", set: true}, 99, "c/d/e/f,c/d/g,c0,z/1,z/2,z/sub/3|", false},
		{"after group", "", "/", listPos{lb: "a/", group: true, set: true}, 99, "b,c0|c/,z/", false},
		{"after key in tree", "", "", listPos{lb: "a/x", set: true}, 99, "a/y/z,b,c/d/e/f,c/d/g,c0,z/1,z/2,z/sub/3|", false},
		{"start-after prefix key", "", "/", listPos{lb: "a/x", set: true}, 99, "b,c0|c/,z/", false},
		{"delimiter longer", "", "/y", listPos{}, 99, "a-b,a.txt,a/x,b,c/d/e/f,c/d/g,c0,z/1,z/2,z/sub/3|a/y", false},
	}
	for _, c := range cases {
		r := walk(t, srv, c.prefix, c.delim, c.from, c.max)
		if got := keysOf(r); got != c.want || r.trunc != c.trunc {
			t.Errorf("%s: got %q trunc %v, want %q trunc %v", c.name, got, r.trunc, c.want, c.trunc)
		}
	}
}

func TestWalker_ResumePositionAfterEveryPage(t *testing.T) {
	srv := listServer(t)
	for _, delim := range []string{"", "/"} {
		for max := 1; max <= 4; max++ {
			var all []string
			from := listPos{}
			for i := 0; i < 50; i++ {
				r := walk(t, srv, "", delim, from, max)
				all = append(all, strings.Split(keysOf(r), "|")[0])
				all = append(all, strings.Split(keysOf(r), "|")[1])
				if !r.trunc {
					break
				}
				if !r.next.set {
					t.Fatalf("truncated without a position (delim %q max %d)", delim, max)
				}
				from = r.next
			}
			got := strings.Join(all, ",")
			if strings.Count(got, "z/sub/3")+strings.Count(got, "z/,") > 1 {
				t.Errorf("repeated entry (delim %q max %d): %s", delim, max, got)
			}
		}
	}
}

func TestWalker_BudgetEndsThePageWithAResumablePosition(t *testing.T) {
	srv := listServer(t)
	old := maxListWork
	maxListWork = 3
	defer func() { maxListWork = old }()
	got := map[string]bool{}
	from := listPos{}
	pages := 0
	for ; pages < 100; pages++ {
		r := walk(t, srv, "", "", from, 1000)
		for _, o := range r.contents {
			if got[o.key] {
				t.Fatalf("%q listed twice", o.key)
			}
			got[o.key] = true
		}
		if !r.trunc {
			break
		}
		if r.next == from {
			t.Fatal("a truncated page that made no progress")
		}
		from = r.next
	}
	if len(got) != len(listKeys) || pages < 2 {
		t.Errorf("listed %d of %d keys in %d pages", len(got), len(listKeys), pages)
	}
}

func TestWalker_MissingDirectoryIsAnError(t *testing.T) {
	srv := listServer(t)
	w := &walker{s: srv.store, bkt: "absent", max: 5}
	if _, err := w.run(); err == nil {
		t.Error("walking a directory that does not exist reported success")
	}
}
