package s3

import (
	"fmt"
	"testing"
)

// A directory wider than the work budget must still yield full pages: the
// budget is charged as entries are consumed, so a page ends because it is full
// (or because the budget is spent on entries it walked past), never after one
// key because the directory was big.
func TestWalker_WideDirectoryStillFillsPages(t *testing.T) {
	srv := rwServer(t)
	if err := srv.store.fsys.MkDir("/flat", 0o755); err != nil {
		t.Fatal(err)
	}
	const n = 50
	for i := 0; i < n; i++ {
		if err := srv.store.put("flat", fmt.Sprintf("k%03d", i), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	old := maxListWork
	maxListWork = 10
	defer func() { maxListWork = old }()

	got, pages := 0, 0
	from := listPos{}
	for ; pages < 100; pages++ {
		w := &walker{s: srv.store, bkt: "flat", from: from, max: 20}
		r, err := w.run()
		if err != nil {
			t.Fatal(err)
		}
		got += len(r.contents)
		if !r.trunc {
			break
		}
		from = r.next
	}
	if got != n {
		t.Fatalf("listed %d of %d keys", got, n)
	}
	if pages > 4 {
		t.Errorf("%d pages for %d keys at max-keys 20: pages are not filling", pages+1, n)
	}
}

// Past the prefix range nothing can match, so the walk ends there instead of
// walking on and ending the page truncated and empty.
func TestWalker_EndsAtTheEdgeOfThePrefixRange(t *testing.T) {
	srv := listServer(t)
	old := maxListWork
	maxListWork = 3
	defer func() { maxListWork = old }()
	r := walk(t, srv, "a-", "", listPos{}, 1000)
	if got := keysOf(r); got != "a-b|" || r.trunc {
		t.Errorf("got %q trunc %v, want a-b| and not truncated", got, r.trunc)
	}
}
