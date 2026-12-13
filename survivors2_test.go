package s3

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"testing"

	filesystem "github.com/go-filesystems/interface"
)

func TestNotExist_Cases(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"nil":          {nil, false},
		"os":           {fs.ErrNotExist, true},
		"wrapped":      {errors.Join(errors.New("x"), fs.ErrNotExist), true},
		"no such key":  {errNoSuchKeyErr, true},
		"driver text":  {errors.New("entry not found"), true},
		"other":        {errBoom, false},
		"not-at-end":   {errors.New("not found here"), false},
		"permission":   {fs.ErrPermission, false},
		"empty string": {errors.New(""), false},
	} {
		if got := notExist(tc.err); got != tc.want {
			t.Errorf("%s: notExist(%v) = %v", name, tc.err, got)
		}
	}
}

func TestSendable_ReaderKind(t *testing.T) {
	s := &Server{}
	hf := hostFake{Reader: bytes.NewReader([]byte("0123456789"))}
	if _, ok := s.sendable(hf, 2, 3).(*io.LimitedReader); !ok {
		t.Error("a HostFile that seeks must be sent from its own position")
	}
	hf.seekErr = errBoom
	if _, ok := s.sendable(hf, 2, 3).(*io.SectionReader); !ok {
		t.Error("a HostFile that cannot seek must fall back to a section")
	}
}

// ---- readBody ---------------------------------------------------------

type tailErr struct {
	data []byte
	err  error
}

func (r *tailErr) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func bodyReq(body io.Reader, length int64) *http.Request {
	r, _ := http.NewRequest(http.MethodPut, "http://s3.example.org/lst/k", body)
	r.ContentLength = length
	r.Header.Set("x-amz-content-sha256", unsignedPayload)
	return r
}

func TestReadBody_ReadErrorAfterTheWholeBody(t *testing.T) {
	// Every declared byte arrives, then the connection fails: the object must
	// not be stored as if it were complete.
	if _, e := readBody(bodyReq(&tailErr{data: []byte("hello"), err: errBoom}, 5), 100); e != errIncompleteBody {
		t.Errorf("got %v", e)
	}
	if b, e := readBody(bodyReq(&tailErr{data: []byte("hello"), err: io.EOF}, 5), 100); e.code != "" || string(b) != "hello" {
		t.Errorf("a clean body: %q %v", b, e)
	}
}

func TestReadBody_MoreThanItsLimitDespiteTheDeclaredLength(t *testing.T) {
	r := bodyReq(strings.NewReader(strings.Repeat("x", 100)), 10)
	if _, e := readBody(r, 16); e != errEntityTooLarge {
		t.Errorf("got %v", e)
	}
}

// ---- write failures ---------------------------------------------------

func TestHTTP_ReadOnlyBackendErrors(t *testing.T) {
	put := func(srv *Server) int {
		w := do(t, srv, signedBody(t, srv, http.MethodPut, "http://s3.example.org/lst/new", []byte("x"), ""))
		if w.Code == http.StatusForbidden && !strings.Contains(w.Body.String(), "<Code>"+errReadOnly.code+"</Code>") {
			t.Errorf("403 with another code: %s", w.Body)
		}
		return w.Code
	}
	for name, err := range map[string]error{
		"permission": fs.ErrPermission,
		"text":       errors.New("device is Read-Only"),
	} {
		if got := put(faultedRW(t, map[string]error{"WriteFile /lst/new": err})); got != errReadOnly.status {
			t.Errorf("%s: %d", name, got)
		}
	}
	if got := put(faultedRW(t, map[string]error{"WriteFile /lst/new": errBoom})); got != errInternal.status {
		t.Errorf("a plain failure: %d", got)
	}
	if isReadOnlyErr(nil) || isReadOnlyErr(errBoom) || !isReadOnlyErr(fs.ErrPermission) {
		t.Error("isReadOnlyErr")
	}
}

func TestHTTP_DeleteObjectsBodyRefusals(t *testing.T) {
	srv := faultedRW(t, nil)
	target := "http://s3.example.org/lst?delete"
	body := []byte("<Delete><Object><Key>b</Key></Object></Delete>")
	noLen := func(r *http.Request) { r.ContentLength = -1 }
	wantErr(t, "no length", do(t, srv, signedBody(t, srv, http.MethodPost, target, body, "", noLen)), errMissingLength)
	wantErr(t, "wrong payload hash", do(t, srv, signedBody(t, srv, http.MethodPost, target, body, strings.Repeat("0", 64))), errContentSHA)
	if _, err := srv.store.fsys.Stat("/lst/b"); err != nil {
		t.Errorf("a refused request deleted the object: %v", err)
	}
}

// ---- listing: where the work stops -----------------------------------

type countFS struct {
	filesystem.Filesystem
	listed []string
}

func (c *countFS) ListDir(p string) ([]filesystem.DirEntry, error) {
	c.listed = append(c.listed, p)
	return c.Filesystem.ListDir(p)
}

func counted(srv *Server) *countFS {
	c := &countFS{Filesystem: srv.store.fsys}
	srv.store.fsys = c
	return c
}

func TestList_NoDirectoryIsReadAfterThePageIsFull(t *testing.T) {
	srv := listServer(t)
	c := counted(srv)
	res := listPage(t, srv, "max-keys=1")
	if !res.IsTruncated || len(res.Contents) != 1 {
		t.Fatalf("page: %+v", res)
	}
	if len(c.listed) != 1 {
		t.Errorf("directories read for a one-key page: %v", c.listed)
	}
}

func TestList_AGroupIsReadOnlyUntilItsFirstKey(t *testing.T) {
	srv := listServer(t)
	for _, k := range []string{"p/1/f", "p/2/f", "p/3/f"} {
		if err := srv.store.put("lst", k, []byte(k)); err != nil {
			t.Fatal(err)
		}
	}
	c := counted(srv)
	res := listPage(t, srv, "delimiter=%2F&max-keys=1000")
	var got []string
	for _, p := range res.CommonPrefixes {
		got = append(got, p.Prefix)
	}
	if !strings.Contains(strings.Join(got, ","), "p/") {
		t.Fatalf("prefixes: %v", got)
	}
	for _, p := range c.listed {
		if strings.HasPrefix(p, "/lst/p/2") || strings.HasPrefix(p, "/lst/p/3") {
			t.Errorf("read %s after the group was known", p)
		}
	}
}

func TestList_APrefixDoesNotReadOutsideItsRange(t *testing.T) {
	srv := listServer(t)
	c := counted(srv)
	res := listPage(t, srv, "prefix=z%2F")
	if len(res.Contents) != 3 {
		t.Fatalf("contents: %+v", res.Contents)
	}
	for _, p := range c.listed {
		if p != "/lst" && !strings.HasPrefix(p, "/lst/z") {
			t.Errorf("read %s for prefix z/", p)
		}
	}
}

func TestList_AnUnreadableSubdirectoryFailsTheListing(t *testing.T) {
	srv := faultedRW(t, map[string]error{"ListDir /lst/a": errBoom})
	wantErr(t, "list", do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/lst?list-type=2")), errInternal)
}

func TestList_ADelimiterThatIsNotASlashNeverRepeatsAPrefix(t *testing.T) {
	srv := listServer(t)
	keys := append([]string(nil), listKeys...)
	for _, k := range []string{"d-x/f", "d-y/h", "d-z", "e"} {
		if err := srv.store.put("lst", k, []byte(k)); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	for _, delim := range []string{"-", "x", "/"} {
		for max := 1; max <= 4; max++ {
			got := pageThrough(t, srv, "", delim, max)
			want := expected(keys, "", delim)
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("delimiter %q max %d:\n got %v\nwant %v", delim, max, got, want)
			}
		}
	}
}
