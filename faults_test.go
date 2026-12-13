package s3

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
)

var errBoom = errors.New("boom")

// faultFS makes one operation on one path fail, and passes the rest through.
// It embeds the interface only, so it is NOT an Opener: the read-into-memory
// path is the one it exercises.
type faultFS struct {
	filesystem.Filesystem
	errs map[string]error // "Op /path" -> error
}

func (f *faultFS) fault(op, p string) error { return f.errs[op+" "+p] }

func (f *faultFS) ListDir(p string) ([]filesystem.DirEntry, error) {
	if err := f.fault("ListDir", p); err != nil {
		return nil, err
	}
	return f.Filesystem.ListDir(p)
}

func (f *faultFS) Stat(p string) (filesystem.Stat, error) {
	if err := f.fault("Stat", p); err != nil {
		return nil, err
	}
	return f.Filesystem.Stat(p)
}

func (f *faultFS) ReadFile(p string) ([]byte, error) {
	if err := f.fault("ReadFile", p); err != nil {
		return nil, err
	}
	return f.Filesystem.ReadFile(p)
}

func (f *faultFS) MkDir(p string, perm os.FileMode) error {
	if err := f.fault("MkDir", p); err != nil {
		return err
	}
	return f.Filesystem.MkDir(p, perm)
}

func (f *faultFS) WriteFile(p string, data []byte, perm os.FileMode) error {
	if err := f.fault("WriteFile", p); err != nil {
		return err
	}
	return f.Filesystem.WriteFile(p, data, perm)
}

func (f *faultFS) DeleteFile(p string) error {
	if err := f.fault("DeleteFile", p); err != nil {
		return err
	}
	return f.Filesystem.DeleteFile(p)
}

func (f *faultFS) DeleteDir(p string) error {
	if err := f.fault("DeleteDir", p); err != nil {
		return err
	}
	return f.Filesystem.DeleteDir(p)
}

// faulty wraps the server's filesystem; the server and the returned store both
// see the faults.
func faulty(srv *Server, errs map[string]error) store {
	f := &faultFS{Filesystem: srv.store.fsys, errs: errs}
	srv.store.fsys = f
	return srv.store
}

func wantErr(t *testing.T, name string, w *httptest.ResponseRecorder, e apiError) {
	t.Helper()
	if w.Code != e.status || !strings.Contains(w.Body.String(), "<Code>"+e.code+"</Code>") {
		t.Errorf("%s: got %d %s, want %d %s", name, w.Code, w.Body, e.status, e.code)
	}
}

func TestStore_NamesAndBuckets(t *testing.T) {
	srv := listServer(t)
	st := srv.store
	for name, want := range map[string]bool{
		"lst": true, "": false, ".": false, "..": false, "a/b": false, "nope": false,
		"back\\slash": false, "nul\x00": false, strings.Repeat("x", 256): false,
	} {
		if got := st.hasBucket(name); got != want {
			t.Errorf("hasBucket(%q) = %v", name, got)
		}
	}
	bs, err := st.buckets()
	found := false
	for _, b := range bs {
		found = found || b.name == "lst"
	}
	if err != nil || !found {
		t.Errorf("buckets: %v %v", bs, err)
	}
	fst := faulty(srv, map[string]error{"ListDir /": errBoom})
	if _, err := fst.buckets(); !errors.Is(err, errBoom) {
		t.Errorf("buckets over a failing listing: %v", err)
	}
}

type plainStat struct {
	mode uint16
	size uint64
}

func (s plainStat) Mode() uint16  { return s.mode }
func (s plainStat) Size() uint64  { return s.size }
func (s plainStat) Inode() uint64 { return 1 }

type timedStat struct {
	plainStat
	t time.Time
}

func (s timedStat) ModTime() time.Time { return s.t }

func TestStore_ModTimes(t *testing.T) {
	epoch := time.Unix(0, 0).UTC()
	if got := modTimeFrom(plainStat{}); !got.Equal(epoch) {
		t.Errorf("a stat without a time: %v", got)
	}
	when := time.Date(2020, 5, 6, 7, 8, 9, 0, time.FixedZone("x", 3600))
	got := modTimeFrom(timedStat{t: when})
	if !got.Equal(when) || got.Location() != time.UTC {
		t.Errorf("a stat with a time: %v", got)
	}
	srv := listServer(t)
	if got := srv.store.modTimeOf("/lst/missing"); !got.Equal(epoch) {
		t.Errorf("modTimeOf a missing path: %v", got)
	}
}

func TestObjectPath_Containment(t *testing.T) {
	for _, c := range []struct{ bkt, key, want string }{
		{"b", "x", "/b/x"},
		{"b", "x/../y", "/b/y"},
		{"b", "", "/b"},
		{"b", "../x", "\x00invalid"},
		{"b", "x/../../y", "\x00invalid"},
		{"b", "k\x00x", "\x00invalid"},
		{"b\x00", "k", "\x00invalid"},
		{"b", "/x", "/b/x"},
	} {
		if got := objectPath(c.bkt, c.key); got != c.want {
			t.Errorf("objectPath(%q,%q) = %q, want %q", c.bkt, c.key, got, c.want)
		}
	}
}

func TestStore_PutRefusals(t *testing.T) {
	srv := listServer(t)
	st := srv.store
	if err := st.put("lst", "k\x00x", []byte("x")); !errors.Is(err, errNoSuchKeyErr) {
		t.Errorf("a NUL key: %v", err)
	}
	if err := st.put("lst", "b/x", []byte("x")); !errors.Is(err, errKeyIsPrefixErr) {
		t.Errorf("a key below a file: %v", err)
	}
	if err := st.put("lst", "a", []byte("x")); !errors.Is(err, errKeyIsPrefixErr) {
		t.Errorf("a key that is a directory: %v", err)
	}
	if b, _ := st.fsys.ReadFile("/lst/a/x"); string(b) != "a/x" {
		t.Errorf("a refused put damaged the tree: %q", b)
	}
	for name, errs := range map[string]map[string]error{
		"mkdir":     {"MkDir /lst/n": errBoom},
		"stat":      {"Stat /lst/n": errBoom},
		"writefile": {"WriteFile /lst/n/x": errBoom},
	} {
		fst := faulty(listServer(t), errs)
		if err := fst.put("lst", "n/x", []byte("x")); !errors.Is(err, errBoom) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStore_RemoveCases(t *testing.T) {
	srv := listServer(t)
	st := srv.store
	if err := st.remove("lst", "k\x00x"); err != nil {
		t.Errorf("a NUL key: %v", err)
	}
	if err := st.remove("lst", "nothing/here"); err != nil {
		t.Errorf("a missing key: %v", err)
	}
	if err := st.remove("lst", "a"); err != nil || !st.isDirPath("/lst/a") {
		t.Errorf("a prefix is not an object: %v dir=%v", err, st.isDirPath("/lst/a"))
	}
	// Directories left empty go; the others and the bucket stay.
	if err := st.remove("lst", "c/d/e/f"); err != nil || st.isDirPath("/lst/c/d/e") || !st.isDirPath("/lst/c/d") {
		t.Errorf("after c/d/e/f: %v", err)
	}
	if err := st.remove("lst", "c/d/g"); err != nil || st.isDirPath("/lst/c") || !st.hasBucket("lst") {
		t.Errorf("after c/d/g: %v", err)
	}
	if err := st.remove("lst", "z/1"); err != nil || !st.isDirPath("/lst/z") {
		t.Errorf("z still holds z/2: %v", err)
	}
	if b, err := st.fsys.ReadFile("/lst/z/2"); err != nil || string(b) != "z/2" {
		t.Errorf("a sibling was damaged: %q %v", b, err)
	}

	fst := faulty(listServer(t), map[string]error{"Stat /lst/b": errBoom})
	if err := fst.remove("lst", "b"); !errors.Is(err, errBoom) {
		t.Errorf("stat error: %v", err)
	}
	fst = faulty(listServer(t), map[string]error{"DeleteFile /lst/b": errBoom})
	if err := fst.remove("lst", "b"); !errors.Is(err, errBoom) || !fst.isDirPath("/lst") {
		t.Errorf("delete error: %v", err)
	}
	if _, err := fst.fsys.Stat("/lst/b"); err != nil {
		t.Errorf("the file went anyway: %v", err)
	}
	// A failure while pruning does not undo the delete.
	for name, errs := range map[string]map[string]error{
		"listdir":   {"ListDir /lst/z/sub": errBoom},
		"deletedir": {"DeleteDir /lst/z/sub": errBoom},
	} {
		fst = faulty(listServer(t), errs)
		if err := fst.remove("lst", "z/sub/3"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := fst.fsys.Stat("/lst/z/sub/3"); err == nil {
			t.Errorf("%s: the object is still there", name)
		}
	}
}

type badFile struct{ filesystem.File }

func (badFile) ReadAt([]byte, int64) (int, error) { return 0, errBoom }
func (badFile) Close() error                      { return nil }

// openerFS adds Opener to a faultFS.
type openerFS struct {
	*faultFS
	f   filesystem.File
	err error
}

func (o openerFS) OpenFile(string) (filesystem.File, error) { return o.f, o.err }

func TestStore_OpenAndETagFailures(t *testing.T) {
	srv := listServer(t)
	fst := faulty(srv, map[string]error{"ReadFile /lst/b": errBoom, "Stat /lst/c0": nil})
	if _, _, err := fst.open("/lst/b", 100); !errors.Is(err, errBoom) {
		t.Errorf("read error: %v", err)
	}
	if o, err := fst.head("lst", "b", 100); err != nil || o.etag != "" || o.size != 1 {
		t.Errorf("head with unreadable content: %+v %v", o, err)
	}
	if _, _, err := fst.open("/lst/a.txt", 2); !errors.Is(err, errTooLargeErr) {
		t.Errorf("over the limit: %v", err)
	}
	fs2 := faulty(listServer(t), map[string]error{"Stat /lst/b": errBoom})
	if _, _, err := fs2.open("/lst/b", 100); !errors.Is(err, errBoom) {
		t.Errorf("stat error: %v", err)
	}

	base := listServer(t)
	fb := &faultFS{Filesystem: base.store.fsys, errs: map[string]error{}}
	mk := func(f filesystem.File, err error) store {
		return store{fsys: openerFS{faultFS: fb, f: f, err: err}, etags: newETagCache()}
	}
	if _, _, err := mk(nil, errBoom).open("/lst/b", 100); !errors.Is(err, errBoom) {
		t.Errorf("open error: %v", err)
	}
	if _, _, err := mk(nil, nil).open("/lst/b", 100); !errors.Is(err, errNilFile) {
		t.Errorf("a nil file: %v", err)
	}
	if o, err := mk(badFile{}, nil).head("lst", "b", 100); err != nil || o.etag != "" {
		t.Errorf("head over a file that cannot be read: %+v %v", o, err)
	}
}

func TestETagCache_PeekAndEviction(t *testing.T) {
	c := newETagCache()
	mod := time.Unix(100, 0)
	c.put("p", etagEntry{size: 1, modTime: mod, etag: "E", hashed: false})
	if got := c.peek("p", 1, mod); got != "" {
		t.Errorf("peek of a synthetic ETag: %q", got)
	}
	c.put("p", etagEntry{size: 1, modTime: mod, etag: "E", hashed: true})
	if got := c.peek("p", 1, mod); got != "E" {
		t.Errorf("peek: %q", got)
	}
	if c.peek("p", 2, mod) != "" || c.peek("p", 1, mod.Add(time.Second)) != "" || c.peek("q", 1, mod) != "" {
		t.Error("peek ignored the size, the time or the path")
	}
	c.drop("p")
	if c.peek("p", 1, mod) != "" {
		t.Error("dropped, still there")
	}
	for i := 0; i < etagCacheSize+5; i++ {
		c.put("k"+strings.Repeat("x", i%7)+string(rune('A'+i%26))+itoa(i%100)+string(rune(0x100+i)), etagEntry{size: 1, modTime: mod, etag: "E", hashed: true})
	}
	if len(c.m) > etagCacheSize {
		t.Errorf("the cache holds %d entries", len(c.m))
	}
}

func TestRequestID(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("x-amz-request-id", "given")
	if got := requestID(r); got != "given" {
		t.Errorf("a given id: %q", got)
	}
	r = httptest.NewRequest("GET", "/", nil)
	a, b := requestID(r), requestID(r)
	if len(a) != 16 || len(b) != 16 || a == b {
		t.Errorf("generated ids: %q %q", a, b)
	}
}

func TestWriteError_HeadHasNoBody(t *testing.T) {
	srv := listServer(t)
	w := do(t, srv, signed(t, srv, http.MethodHead, "http://s3.example.org/lst/missing"))
	if w.Code != 404 || w.Body.Len() != 0 {
		t.Errorf("HEAD of a missing key: %d %q", w.Code, w.Body)
	}
	w = do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/lst/missing"))
	wantErr(t, "GET of a missing key", w, errNoSuchKey)
}

func TestWriteXML_UnencodableIs500(t *testing.T) {
	w := httptest.NewRecorder()
	writeXML(w, httptest.NewRequest("GET", "/", nil), 200, make(chan int))
	if w.Code != errInternal.status {
		t.Errorf("got %d", w.Code)
	}
}

func TestServerDefaults(t *testing.T) {
	if _, err := New(nil, func(string) (string, bool) { return "", false }); !errors.Is(err, errNilFilesystem) {
		t.Errorf("nil filesystem: %v", err)
	}
	srv := listServer(t)
	if _, err := New(srv.store.fsys, nil); !errors.Is(err, errNoCredentials) {
		t.Errorf("nil credentials: %v", err)
	}
	s, err := New(srv.store.fsys, srv.Credentials)
	if err != nil || !s.ReadOnly {
		t.Errorf("a new server must start read-only: %v", err)
	}
	s = &Server{}
	if s.skew() != defaultSkew {
		t.Errorf("default skew %v", s.skew())
	}
	s.ClockSkew = time.Minute
	if s.skew() != time.Minute {
		t.Errorf("skew %v", s.skew())
	}
	if d := time.Since(s.now()); d < 0 || d > time.Minute {
		t.Errorf("default clock off by %v", d)
	}
	fixed := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	s.Clock = func() time.Time { return fixed }
	if !s.now().Equal(fixed) {
		t.Error("the Clock was not used")
	}
}

func TestParseRange_Table(t *testing.T) {
	type out struct {
		lo, hi int64
		ok     bool
	}
	for _, c := range []struct {
		v    string
		size int64
		want out
	}{
		{"bytes=0-4", 10, out{0, 4, true}},
		{"bytes=0-0", 10, out{0, 0, true}},
		{"bytes=9-9", 10, out{9, 9, true}},
		{"bytes=5-", 10, out{5, 9, true}},
		{"bytes=5-99", 10, out{5, 9, true}},
		{"bytes=2-x", 10, out{2, 9, true}},
		{"bytes=-3", 10, out{7, 9, true}},
		{"bytes=-1", 10, out{9, 9, true}},
		{"bytes=-99", 10, out{0, 9, true}},
		{"bytes=-10", 10, out{0, 9, true}},
		{"bytes=-0", 10, out{}},
		{"bytes=--1", 10, out{}},
		{"bytes=-", 10, out{}},
		{"bytes=-x", 10, out{}},
		{"bytes=-5-", 10, out{}},
		{"bytes=10-", 10, out{}},
		{"bytes=11-12", 10, out{}},
		{"bytes=5-2", 10, out{}},
		{"bytes=a-b", 10, out{}},
		{"bytes=3", 10, out{}},
		{"bytes=1-2,3-4", 10, out{}},
		{"items=0-1", 10, out{}},
		{"0-1", 10, out{}},
		{"bytes=-5", 0, out{}},
		{"bytes=0-", 0, out{}},
	} {
		lo, hi, ok := parseRange(c.v, c.size)
		if !ok {
			lo, hi = 0, 0 // the values of a refusal are not part of the contract
		}
		if (out{lo, hi, ok}) != c.want {
			t.Errorf("parseRange(%q,%d) = %d,%d,%v, want %+v", c.v, c.size, lo, hi, ok, c.want)
		}
	}
}

func TestSplitPath_Table(t *testing.T) {
	for _, c := range []struct{ in, b, k string }{
		{"", "", ""}, {"/", "", ""}, {"/b", "b", ""}, {"b", "b", ""}, {"/b/", "b", ""},
		{"/b/k", "b", "k"}, {"/b/k/x/", "b", "k/x/"}, {"//k", "", "k"},
	} {
		if b, k := splitPath(c.in); b != c.b || k != c.k {
			t.Errorf("splitPath(%q) = %q,%q", c.in, b, k)
		}
	}
}

// hostFake is a HostFile over memory, whose Seek can be made to fail.
type hostFake struct {
	*bytes.Reader
	seekErr error
}

func (h hostFake) Seek(off int64, whence int) (int64, error) {
	if h.seekErr != nil {
		return 0, h.seekErr
	}
	return h.Reader.Seek(off, whence)
}
func (h hostFake) Close() error                          { return nil }
func (h hostFake) SyscallConn() (syscall.RawConn, error) { return nil, errBoom }
func (h hostFake) HostFile()                             {}
func (h hostFake) Size() int64                           { return h.Reader.Size() }

func TestSendable_HostFileAndFallback(t *testing.T) {
	s := &Server{}
	for _, seekErr := range []error{nil, errBoom} {
		hf := hostFake{Reader: bytes.NewReader([]byte("0123456789")), seekErr: seekErr}
		got, err := io.ReadAll(s.sendable(hf, 3, 4))
		if err != nil || string(got) != "3456" {
			t.Errorf("seekErr %v: %q %v", seekErr, got, err)
		}
	}
	got, _ := io.ReadAll(s.sendable(bytes.NewReader([]byte("0123456789")), 6, 2))
	if string(got) != "67" {
		t.Errorf("plain ReaderAt: %q", got)
	}
}

func TestHTTP_FailuresAndMissingBuckets(t *testing.T) {
	srv := listServer(t)
	w := do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/nobucket/k"))
	wantErr(t, "GET in a missing bucket", w, errNoSuchBucket)
	w = do(t, srv, signedBody(t, srv, http.MethodPut, "http://s3.example.org/nobucket/k", []byte("x"), ""))
	wantErr(t, "PUT in a missing bucket", w, errNoSuchBucket)
	w = do(t, srv, signed(t, srv, http.MethodPost, "http://s3.example.org/"))
	wantErr(t, "POST on the service", w, errNotImplemented)
	w = do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/lst?list-type=1"))
	wantErr(t, "list-type 1", w, errNotImplemented)
	long := strings.Repeat("p", maxKeyBytes+1)
	for _, q := range []string{"prefix=", "delimiter=", "start-after="} {
		w = do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/lst?list-type=2&"+q+long))
		wantErr(t, q+" too long", w, errInvalidArgument)
		ok := strings.Repeat("p", maxKeyBytes)
		w = do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/lst?list-type=2&"+q+ok))
		if w.Code != 200 {
			t.Errorf("%s at the limit: %d", q, w.Code)
		}
	}

	faulty(srv, map[string]error{"ListDir /": errBoom, "ListDir /lst": errBoom})
	wantErr(t, "buckets", do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/")), errInternal)
	wantErr(t, "list", do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/lst?list-type=2")), errInternal)
}

func TestHTTP_ZeroLengthObject(t *testing.T) {
	srv := listServer(t)
	w := do(t, srv, signedBody(t, srv, http.MethodPut, "http://s3.example.org/lst/empty", nil, ""))
	if w.Code != 200 {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/lst/empty"))
	if w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Content-Length") != "0" {
		t.Errorf("GET: %d %q %q", w.Code, w.Body, w.Header().Get("Content-Length"))
	}
	r := signed(t, srv, http.MethodGet, "http://s3.example.org/lst/empty")
	r.Header.Set("Range", "bytes=0-")
	// The range header is not signed, so a signature made without it holds.
	if w := do(t, srv, r); w.Code != 416 {
		t.Errorf("range on an empty object: %d", w.Code)
	}
}

func TestHTTP_WriteFailuresAreReportedWithTheirCodes(t *testing.T) {
	put := func(srv *Server, key, body string) *httptest.ResponseRecorder {
		return do(t, srv, signedBody(t, srv, http.MethodPut, "http://s3.example.org/lst/"+key, []byte(body), ""))
	}
	srv := faultedRW(t, map[string]error{"WriteFile /lst/new": errBoom})
	wantErr(t, "put backend failure", put(srv, "new", "x"), errInternal)
	srv = faultedRW(t, nil)
	wantErr(t, "put onto a prefix", put(srv, "a", "x"), errKeyIsPrefix)
	wantErr(t, "put with an invalid key", put(srv, "a%00b", "x"), errInvalidKey)
	r := signedBody(t, srv, http.MethodPut, "http://s3.example.org/lst/new", []byte("x"), "", withHeader("x-amz-copy-source", "/lst/a.txt"))
	wantErr(t, "copy source", do(t, srv, r), errNotImplemented)
	wantErr(t, "put with a sub-resource", do(t, srv, signedBody(t, srv, http.MethodPut, "http://s3.example.org/lst/new?acl", []byte("x"), "")), errNotImplemented)

	// DeleteObject.
	srv = faultedRW(t, map[string]error{"DeleteFile /lst/b": errBoom})
	wantErr(t, "delete backend failure", do(t, srv, signed(t, srv, http.MethodDelete, "http://s3.example.org/lst/b")), errInternal)
	wantErr(t, "delete sub-resource", do(t, srv, signed(t, srv, http.MethodDelete, "http://s3.example.org/lst/b?acl")), errNotImplemented)
	wantErr(t, "delete invalid key", do(t, srv, signed(t, srv, http.MethodDelete, "http://s3.example.org/lst/a%00b")), errInvalidKey)
	if w := do(t, srv, signed(t, srv, http.MethodDelete, "http://s3.example.org/lst/a.txt")); w.Code != 204 {
		t.Errorf("delete: %d", w.Code)
	}

	// DeleteObjects.
	del := func(srv *Server, body string) *httptest.ResponseRecorder {
		return do(t, srv, signedBody(t, srv, http.MethodPost, "http://s3.example.org/lst?delete", []byte(body), ""))
	}
	wantErr(t, "delete with no body", del(srv, ""), errMalformedXML)
	wantErr(t, "delete with no objects", del(srv, "<Delete></Delete>"), errMalformedXML)
	wantErr(t, "delete with junk", del(srv, "<Delete><Object>"), errMalformedXML)
	wantErr(t, "delete with a huge body", del(srv, "<Delete>"+strings.Repeat(" ", maxDeleteBody+1)+"</Delete>"), errMalformedXML)
	many := "<Delete>" + strings.Repeat("<Object><Key>q</Key></Object>", maxDeleteKeys+1) + "</Delete>"
	wantErr(t, "delete with too many keys", del(srv, many), errMalformedXML)
	w := del(srv, "<Delete><Object><Key>b</Key></Object><Object><Key>../bad</Key></Object><Object><Key>c0</Key></Object></Delete>")
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "<Deleted><Key>c0</Key></Deleted>") ||
		!strings.Contains(body, "<Code>"+errInternal.code+"</Code>") || !strings.Contains(body, "<Key>b</Key>") {
		t.Errorf("mixed delete: %d %s", w.Code, body)
	}
	if !strings.Contains(body, "<Code>"+errInvalidKey.code+"</Code>") {
		t.Errorf("the invalid key was not reported: %s", body)
	}
	w = del(srv, "<Delete><Quiet>true</Quiet><Object><Key>z/2</Key></Object></Delete>")
	if w.Code != 200 || strings.Contains(w.Body.String(), "<Deleted>") {
		t.Errorf("quiet delete: %d %s", w.Code, w.Body)
	}
	wantErr(t, "delete with a sub-resource", do(t, srv, signedBody(t, srv, http.MethodPost, "http://s3.example.org/lst?delete&acl", []byte("<Delete/>"), "")), errNotImplemented)
}

func faultedRW(t *testing.T, errs map[string]error) *Server {
	t.Helper()
	srv := listServer(t)
	srv.ReadOnly = false
	if errs != nil {
		faulty(srv, errs)
	}
	return srv
}

func TestHTTP_BucketLifecycleFailures(t *testing.T) {
	mk := func(srv *Server, name string) *httptest.ResponseRecorder {
		return do(t, srv, signedBody(t, srv, http.MethodPut, "http://s3.example.org/"+name, nil, ""))
	}
	srv := faultedRW(t, nil)
	if w := mk(srv, "fresh"); w.Code != 200 || w.Header().Get("Location") != "/fresh" || !srv.store.hasBucket("fresh") {
		t.Errorf("create: %d %v", w.Code, w.Header())
	}
	wantErr(t, "create twice", mk(srv, "fresh"), errBucketExists)
	wantErr(t, "create with a bad name", mk(srv, "bad%01name"), errInvalidArgument)
	wantErr(t, "create with a sub-resource", do(t, srv, signedBody(t, srv, http.MethodPut, "http://s3.example.org/other?acl", nil, "")), errNotImplemented)
	wantErr(t, "create with a body", do(t, srv, signedBody(t, srv, http.MethodPut, "http://s3.example.org/other", bytes.Repeat([]byte("x"), maxBucketBody+1), "")), errEntityTooLarge)

	srv = faultedRW(t, map[string]error{"MkDir /broken": errBoom})
	wantErr(t, "create backend failure", mk(srv, "broken"), errInternal)

	rm := func(srv *Server, name string) *httptest.ResponseRecorder {
		return do(t, srv, signed(t, srv, http.MethodDelete, "http://s3.example.org/"+name))
	}
	srv = faultedRW(t, nil)
	wantErr(t, "delete a bucket that holds keys", rm(srv, "lst"), errBucketNotEmpty)
	wantErr(t, "delete a missing bucket", rm(srv, "nope"), errNoSuchBucket)
	wantErr(t, "delete bucket with a sub-resource", do(t, srv, signed(t, srv, http.MethodDelete, "http://s3.example.org/lst?acl")), errNotImplemented)
	if w := mk(srv, "empty"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := rm(srv, "empty"); w.Code != 204 || srv.store.hasBucket("empty") {
		t.Errorf("delete empty: %d", w.Code)
	}
	srv = faultedRW(t, map[string]error{"ListDir /lst": errBoom})
	wantErr(t, "delete bucket, listing fails", rm(srv, "lst"), errInternal)
	srv = faultedRW(t, nil)
	mk(srv, "gone")
	faulty(srv, map[string]error{"DeleteDir /gone": errBoom})
	wantErr(t, "delete bucket, removal fails", rm(srv, "gone"), errInternal)
}
