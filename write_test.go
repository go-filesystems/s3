// SPDX-License-Identifier: BSD-3-Clause

package s3

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-volumes/s3/sigv4"
)

// rwServer is a server whose export may be written.
func rwServer(t *testing.T) *Server {
	t.Helper()
	srv := testServer(t)
	srv.ReadOnly = false
	return srv
}

type reqOpt func(*http.Request)

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }

// signedBody signs a request that carries a body. payload "" signs the real
// hash of the body; anything else is signed as given.
func signedBody(t *testing.T, srv *Server, method, target string, body []byte, payload string, opts ...reqOpt) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, target, bytes.NewReader(body))
	r.Host = "s3.example.org"
	r.ContentLength = int64(len(body))
	for _, o := range opts {
		o(r)
	}
	if payload == "" {
		payload = sigv4.HashSHA256(body)
	}
	sigv4.New("eu-west-1", "s3", sigv4.Credentials{AccessKeyID: testKeyID, SecretAccessKey: testSecret}).
		Sign(r, payload, srv.now())
	return r
}

func put(t *testing.T, srv *Server, key string, body []byte, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	return do(t, srv, signedBody(t, srv, http.MethodPut, "http://s3.example.org/photos/"+key, body, "", opts...))
}

func md5Hex(b []byte) string { s := md5.Sum(b); return `"` + hex.EncodeToString(s[:]) + `"` }

func TestReadOnly_RefusesEveryMutationBeforeAnyWork(t *testing.T) {
	srv := testServer(t) // ReadOnly by default
	if !srv.ReadOnly {
		t.Fatal("New must default to ReadOnly")
	}
	cases := []struct{ method, target string }{
		{"PUT", "/photos/new.txt"}, {"DELETE", "/photos/new.txt"}, {"POST", "/photos/new.txt?uploads"},
		{"PUT", "/newbucket"}, {"DELETE", "/photos"}, {"POST", "/photos?delete"},
		{"PUT", "/nosuchbucket/key"}, // refused as read-only, not as a missing bucket
	}
	for _, c := range cases {
		w := do(t, srv, signedBody(t, srv, c.method, "http://s3.example.org"+c.target, []byte("x"), ""))
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "read-only") {
			t.Errorf("%s %s: got %d %q, want 403 read-only", c.method, c.target, w.Code, w.Body.String())
		}
	}
	if w := do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/photos/new.txt")); w.Code != http.StatusNotFound {
		t.Errorf("a refused PUT left an object behind: %d", w.Code)
	}
}

func TestPutGetDelete_RoundTrip(t *testing.T) {
	srv := rwServer(t)
	body := []byte("hello object")
	w := put(t, srv, "new/dir/a.txt", body)
	if w.Code != http.StatusOK || w.Header().Get("ETag") != md5Hex(body) {
		t.Fatalf("put: %d etag %q", w.Code, w.Header().Get("ETag"))
	}
	g := do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/photos/new/dir/a.txt"))
	if g.Code != 200 || g.Body.String() != "hello object" || g.Header().Get("ETag") != md5Hex(body) {
		t.Fatalf("get: %d %q etag %q", g.Code, g.Body.String(), g.Header().Get("ETag"))
	}
	// Same length, rewritten at once: the ETag follows the content.
	body2 := []byte("HELLO OBJECT")
	if w := put(t, srv, "new/dir/a.txt", body2); w.Header().Get("ETag") != md5Hex(body2) {
		t.Fatalf("overwrite etag %q", w.Header().Get("ETag"))
	}
	h := do(t, srv, signed(t, srv, http.MethodHead, "http://s3.example.org/photos/new/dir/a.txt"))
	if h.Header().Get("ETag") != md5Hex(body2) {
		t.Errorf("HEAD kept a stale ETag %q", h.Header().Get("ETag"))
	}
	d := do(t, srv, signedBody(t, srv, http.MethodDelete, "http://s3.example.org/photos/new/dir/a.txt", nil, ""))
	if d.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", d.Code)
	}
	if w := do(t, srv, signed(t, srv, http.MethodHead, "http://s3.example.org/photos/new/dir/a.txt")); w.Code != 404 {
		t.Errorf("deleted object still answers %d", w.Code)
	}
	// The directories the key implied are gone with it, so the name can be an
	// object of its own again.
	if w := put(t, srv, "new", []byte("now a file")); w.Code != 200 {
		t.Errorf("empty parents were left behind: %d %s", w.Code, w.Body)
	}
	// Idempotent, as S3's is.
	if d := do(t, srv, signedBody(t, srv, http.MethodDelete, "http://s3.example.org/photos/never/was", nil, "")); d.Code != 204 {
		t.Errorf("delete of a missing key: %d", d.Code)
	}
}

func TestPut_Refusals(t *testing.T) {
	srv := rwServer(t)
	srv.MaxPutBytes = 16
	small := []byte("0123456789")
	mdBad := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	cases := []struct {
		name string
		key  string
		body []byte
		pay  string
		opts []reqOpt
		want int
		code string
	}{
		{"too large", "big", bytes.Repeat([]byte("x"), 17), "", nil, 413, "EntityTooLarge"},
		{"sha mismatch", "k", small, sigv4.HashSHA256([]byte("other")), nil, 400, "XAmzContentSHA256Mismatch"},
		{"bad md5", "k", small, "", []reqOpt{withHeader("Content-MD5", mdBad)}, 400, "BadDigest"},
		{"not an md5", "k", small, "", []reqOpt{withHeader("Content-MD5", "!!")}, 400, "InvalidDigest"},
		{"streaming", "k", small, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD", nil, 501, "NotImplemented"},
		{"copy source", "k", nil, "", []reqOpt{withHeader("x-amz-copy-source", "/photos/a")}, 501, "NotImplemented"},
		{"dotdot", "a/../b", small, "", nil, 400, "InvalidArgument"},
		{"empty segment", "a//b", small, "", nil, 400, "InvalidArgument"},
		{"trailing slash", "a/", small, "", nil, 400, "InvalidArgument"},
		{"backslash", `a\b`, small, "", nil, 400, "InvalidArgument"},
		{"nul", "a%00b", small, "", nil, 400, "InvalidArgument"},
		{"control", "a%0Ab", small, "", nil, 400, "InvalidArgument"},
		{"subresource acl", "k?acl", small, "", nil, 501, "NotImplemented"},
		{"multipart part", "k?partNumber=1&uploadId=u", small, "", nil, 501, "NotImplemented"},
		{"key too long", strings.Repeat("k", 1025), small, "", nil, 400, "InvalidArgument"},
	}
	for _, c := range cases {
		w := do(t, srv, signedBody(t, srv, http.MethodPut, "http://s3.example.org/photos/"+c.key, c.body, c.pay, c.opts...))
		if w.Code != c.want || !strings.Contains(w.Body.String(), c.code) {
			t.Errorf("%s: got %d %q, want %d %s", c.name, w.Code, w.Body.String(), c.want, c.code)
		}
	}
	// Nothing of that was stored, and nothing escaped the bucket.
	for _, k := range []string{"big", "k", "b", "scratch/c.txt"} {
		if w := do(t, srv, signed(t, srv, http.MethodHead, "http://s3.example.org/photos/"+k)); w.Code == 200 {
			t.Errorf("a refused PUT stored %q", k)
		}
	}
}

func TestPut_LengthIsRequiredAndBoundedBeforeReading(t *testing.T) {
	srv := rwServer(t)
	srv.MaxPutBytes = 1 << 20
	// A body of unknown length (chunked) has no bound to check.
	r := signedBody(t, srv, http.MethodPut, "http://s3.example.org/photos/c", []byte("abc"), "")
	r.ContentLength = -1
	if w := do(t, srv, r); w.Code != http.StatusLengthRequired {
		t.Errorf("chunked: %d", w.Code)
	}
	// A claimed length of a terabyte is refused from the header alone: the
	// body is never read, and nothing is allocated for it.
	r = signedBody(t, srv, http.MethodPut, "http://s3.example.org/photos/huge", []byte("abc"), "")
	r.ContentLength = 1 << 40
	if w := do(t, srv, r); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("1 TiB: %d", w.Code)
	}
	// A body shorter than its claim is an incomplete upload, not an object.
	r = signedBody(t, srv, http.MethodPut, "http://s3.example.org/photos/short", []byte("abc"), "")
	r.ContentLength = 100
	if w := do(t, srv, r); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "IncompleteBody") {
		t.Errorf("short body: %d %s", w.Code, w.Body)
	}
	if w := do(t, srv, signed(t, srv, http.MethodHead, "http://s3.example.org/photos/short")); w.Code == 200 {
		t.Error("an incomplete upload became an object")
	}
}

func TestPut_ConcurrencyIsBounded(t *testing.T) {
	srv := rwServer(t)
	srv.MaxConcurrentPuts = 1
	srv.slots() <- struct{}{} // an upload already in flight
	w := put(t, srv, "k", []byte("x"))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "SlowDown") {
		t.Errorf("got %d %s", w.Code, w.Body)
	}
}

func TestPut_CollisionsWithPrefixesAreRefused(t *testing.T) {
	srv := rwServer(t)
	if w := put(t, srv, "d/f", []byte("1")); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := put(t, srv, "d", []byte("2")); w.Code != http.StatusConflict {
		t.Errorf("a key that is a prefix: %d", w.Code)
	}
	if w := put(t, srv, "d/f/g", []byte("3")); w.Code != http.StatusConflict {
		t.Errorf("a key under an object: %d", w.Code)
	}
	if g := do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/photos/d/f")); g.Body.String() != "1" {
		t.Errorf("the object was damaged: %q", g.Body)
	}
}

func deleteBody(keys ...string) []byte {
	var b strings.Builder
	b.WriteString(`<Delete>`)
	for _, k := range keys {
		b.WriteString(`<Object><Key>` + k + `</Key></Object>`)
	}
	b.WriteString(`</Delete>`)
	return []byte(b.String())
}

func TestDeleteObjects(t *testing.T) {
	srv := rwServer(t)
	put(t, srv, "x/1", []byte("1"))
	put(t, srv, "x/2", []byte("2"))
	w := do(t, srv, signedBody(t, srv, http.MethodPost, "http://s3.example.org/photos?delete", deleteBody("x/1", "x/2", "../bad", "nope"), ""))
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var res deleteResult
	if err := xml.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Deleted) != 3 || len(res.Errors) != 1 || res.Errors[0].Key != "../bad" {
		t.Errorf("deleted %v errors %v", res.Deleted, res.Errors)
	}
	if h := do(t, srv, signed(t, srv, http.MethodHead, "http://s3.example.org/photos/x/1")); h.Code != 404 {
		t.Errorf("x/1 survived: %d", h.Code)
	}
	q := do(t, srv, signedBody(t, srv, http.MethodPost, "http://s3.example.org/photos?delete",
		[]byte(`<Delete><Quiet>true</Quiet><Object><Key>y</Key></Object></Delete>`), ""))
	if strings.Contains(q.Body.String(), "<Deleted>") {
		t.Errorf("quiet mode reported successes: %s", q.Body)
	}
}

func TestDeleteObjects_BombsAreRefused(t *testing.T) {
	srv := rwServer(t)
	many := make([]string, maxDeleteKeys+1)
	for i := range many {
		many[i] = "k"
	}
	big := bytes.Repeat([]byte("<Object><Key>k</Key></Object>"), 50000) // > maxDeleteBody
	for name, body := range map[string][]byte{
		"1001 keys":  deleteBody(many...),
		"over 1 MiB": append(append([]byte("<Delete>"), big...), "</Delete>"...),
		"empty":      []byte(`<Delete></Delete>`),
		"not xml":    []byte(`{"json": true}`),
		"truncated":  []byte(`<Delete><Object><Key>a`),
	} {
		w := do(t, srv, signedBody(t, srv, http.MethodPost, "http://s3.example.org/photos?delete", body, ""))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "MalformedXML") {
			t.Errorf("%s: got %d %s", name, w.Code, w.Body)
		}
	}
	// A claimed 10 GiB body is refused from the header.
	r := signedBody(t, srv, http.MethodPost, "http://s3.example.org/photos?delete", deleteBody("a"), "")
	r.ContentLength = 10 << 30
	if w := do(t, srv, r); w.Code != http.StatusBadRequest {
		t.Errorf("10 GiB claim: %d", w.Code)
	}
}

func TestBucketLifecycle(t *testing.T) {
	srv := rwServer(t)
	mk := func(name string) int {
		return do(t, srv, signedBody(t, srv, http.MethodPut, "http://s3.example.org/"+name, nil, "")).Code
	}
	if c := mk("fresh"); c != 200 {
		t.Fatalf("create: %d", c)
	}
	if c := mk("fresh"); c != http.StatusConflict {
		t.Errorf("create twice: %d", c)
	}
	for _, bad := range []string{"..", "a%5Cb", "a%00b"} {
		if c := mk(bad); c == 200 {
			t.Errorf("bucket %q was created", bad)
		}
	}
	w := do(t, srv, signedBody(t, srv, http.MethodPut, "http://s3.example.org/fresh/k", []byte("v"), ""))
	if w.Code != 200 {
		t.Fatalf("put into the new bucket: %d %s", w.Code, w.Body)
	}
	del := func(name string) *httptest.ResponseRecorder {
		return do(t, srv, signedBody(t, srv, http.MethodDelete, "http://s3.example.org/"+name, nil, ""))
	}
	if d := del("fresh"); d.Code != http.StatusConflict || !strings.Contains(d.Body.String(), "BucketNotEmpty") {
		t.Errorf("delete of a non-empty bucket: %d %s", d.Code, d.Body)
	}
	do(t, srv, signedBody(t, srv, http.MethodDelete, "http://s3.example.org/fresh/k", nil, ""))
	if d := del("fresh"); d.Code != http.StatusNoContent {
		t.Errorf("delete of an empty bucket: %d %s", d.Code, d.Body)
	}
	if d := del("fresh"); d.Code != http.StatusNotFound {
		t.Errorf("delete of a missing bucket: %d", d.Code)
	}
}

// ---- listing ----------------------------------------------------------

var listKeys = []string{"a-b", "a.txt", "a/x", "a/y/z", "b", "c/d/e/f", "c/d/g", "c0", "z/1", "z/2", "z/sub/3"}

func listServer(t *testing.T) *Server {
	t.Helper()
	srv := rwServer(t)
	if err := srv.store.fsys.MkDir("/lst", 0o755); err != nil {
		t.Fatal(err)
	}
	for _, k := range listKeys {
		if err := srv.store.put("lst", k, []byte(k)); err != nil {
			t.Fatal(err)
		}
	}
	return srv
}

// expected is the reference: S3's ordering and grouping over a flat key list.
func expected(keys []string, prefix, delim string) []string {
	ks := append([]string(nil), keys...)
	sort.Strings(ks)
	var out []string
	for _, k := range ks {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		e := k
		if delim != "" {
			if i := strings.Index(k[len(prefix):], delim); i >= 0 {
				e = prefix + k[len(prefix):][:i+len(delim)]
			}
		}
		if len(out) == 0 || out[len(out)-1] != e {
			out = append(out, e)
		}
	}
	return out
}

func listPage(t *testing.T, srv *Server, query string) listBucketResult {
	t.Helper()
	w := do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/lst?list-type=2&"+query))
	if w.Code != 200 {
		t.Fatalf("list %q: %d %s", query, w.Code, w.Body)
	}
	var res listBucketResult
	if err := xml.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	return res
}

// pageThrough follows continuation tokens and returns every entry in order.
func pageThrough(t *testing.T, srv *Server, prefix, delim string, max int) []string {
	t.Helper()
	var got []string
	tok := ""
	for i := 0; i < 200; i++ {
		q := url.Values{"prefix": {prefix}, "delimiter": {delim}, "max-keys": {itoa(max)}}
		if tok != "" {
			q.Set("continuation-token", tok)
		}
		res := listPage(t, srv, q.Encode())
		if res.KeyCount != len(res.Contents)+len(res.CommonPrefixes) || res.KeyCount > max {
			t.Fatalf("KeyCount %d for %d+%d, max %d", res.KeyCount, len(res.Contents), len(res.CommonPrefixes), max)
		}
		// Merge the page in key order, as the client would.
		var page []string
		for _, c := range res.Contents {
			page = append(page, c.Key)
		}
		for _, p := range res.CommonPrefixes {
			page = append(page, p.Prefix)
		}
		sort.Strings(page)
		got = append(got, page...)
		if !res.IsTruncated {
			return got
		}
		if res.NextContinuationToken == "" {
			t.Fatalf("truncated page with no token (#22): prefix %q delim %q max %d", prefix, delim, max)
		}
		tok = res.NextContinuationToken
	}
	t.Fatal("listing did not end")
	return nil
}

func itoa(n int) string {
	return strings.TrimSpace(strings.Join([]string{string(rune('0' + n/10)), string(rune('0' + n%10))}, ""))
}

func TestList_PagingMatchesTheReferenceForEveryShape(t *testing.T) {
	srv := listServer(t)
	for _, prefix := range []string{"", "a", "a/", "a-", "c/d", "c/d/", "z", "zz", "b"} {
		for _, delim := range []string{"", "/", "-", "/y"} {
			want := expected(listKeys, prefix, delim)
			for _, max := range []int{1, 2, 3, 5, 99} {
				got := pageThrough(t, srv, prefix, delim, max)
				if strings.Join(got, "|") != strings.Join(want, "|") {
					t.Errorf("prefix %q delim %q max %d:\n got %v\nwant %v", prefix, delim, max, got, want)
				}
			}
		}
	}
}

func TestList_PageEndingOnCommonPrefixCanBeContinued(t *testing.T) { // issue #22
	srv := rwServer(t)
	srv.store.fsys.MkDir("/lst", 0o755)
	for _, k := range []string{"a/1", "b/1", "c/1"} {
		srv.store.put("lst", k, []byte("x"))
	}
	p1 := listPage(t, srv, "delimiter=/&max-keys=2")
	if !p1.IsTruncated || p1.NextContinuationToken == "" || len(p1.CommonPrefixes) != 2 {
		t.Fatalf("page 1: %+v", p1)
	}
	p2 := listPage(t, srv, "delimiter=/&max-keys=2&continuation-token="+url.QueryEscape(p1.NextContinuationToken))
	if len(p2.CommonPrefixes) != 1 || p2.CommonPrefixes[0].Prefix != "c/" || p2.IsTruncated {
		t.Errorf("page 2: %+v", p2)
	}
}

func TestList_StartAfterAndArguments(t *testing.T) {
	srv := listServer(t)
	res := listPage(t, srv, "start-after=b&delimiter=/")
	var got []string
	for _, c := range res.Contents {
		got = append(got, c.Key)
	}
	for _, p := range res.CommonPrefixes {
		got = append(got, p.Prefix)
	}
	sort.Strings(got)
	if want := expected(listKeys, "", "/"); res.StartAfter != "b" || strings.Join(got, "|") != strings.Join(want[indexOf(want, "b")+1:], "|") {
		t.Errorf("start-after: %v (StartAfter %q)", got, res.StartAfter)
	}
	if res := listPage(t, srv, "max-keys=0"); res.KeyCount != 0 || res.IsTruncated {
		t.Errorf("max-keys=0: %+v", res)
	}
	if res := listPage(t, srv, "max-keys=999999"); res.MaxKeys != 1000 {
		t.Errorf("max-keys is not capped: %d", res.MaxKeys)
	}
	if res := listPage(t, srv, "encoding-type=url&prefix=a%2F"); res.EncodingType != "url" || res.Prefix != "a/" {
		t.Errorf("encoding: %+v", res)
	}
	for _, q := range []string{"max-keys=abc", "max-keys=-1", "encoding-type=base64", "continuation-token=!!!", "continuation-token=Zm9v" /* "foo": no kind byte */, "location", "uploads", "acl"} {
		w := do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/lst?list-type=2&"+q))
		if w.Code != 400 && w.Code != 501 {
			t.Errorf("%s: got %d", q, w.Code)
		}
	}
	long := url.QueryEscape(strings.Repeat("x", maxTokenBytes+1))
	if w := do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/lst?continuation-token="+long)); w.Code != 400 {
		t.Errorf("oversized token: %d", w.Code)
	}
}

func indexOf(s []string, v string) int {
	for i := range s {
		if s[i] == v {
			return i
		}
	}
	return -1
}

func TestList_WorkPerRequestIsBounded(t *testing.T) {
	srv := rwServer(t)
	srv.store.fsys.MkDir("/lst", 0o755)
	var keys []string
	for _, d := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		for _, f := range []string{"1", "2", "3"} {
			keys = append(keys, d+"/"+f)
			srv.store.put("lst", d+"/"+f, []byte("x"))
		}
	}
	old := maxListWork
	maxListWork = 4
	defer func() { maxListWork = old }()

	// A prefix that matches nothing: pages end early, truncated, and the walk
	// still terminates by following the tokens.
	tok, pages := "", 0
	for {
		q := "prefix=nomatch&max-keys=1000"
		if tok != "" {
			q += "&continuation-token=" + url.QueryEscape(tok)
		}
		res := listPage(t, srv, q)
		pages++
		if len(res.Contents) != 0 {
			t.Fatal("matched nothing, listed something")
		}
		if !res.IsTruncated {
			break
		}
		tok = res.NextContinuationToken
		if pages > 100 {
			t.Fatal("no progress under the work bound")
		}
	}
	// And a full listing under the bound is still complete and ordered.
	var got []string
	tok = ""
	for i := 0; i < 200; i++ {
		q := "max-keys=1000"
		if tok != "" {
			q += "&continuation-token=" + url.QueryEscape(tok)
		}
		res := listPage(t, srv, q)
		for _, c := range res.Contents {
			got = append(got, c.Key)
		}
		if !res.IsTruncated {
			break
		}
		tok = res.NextContinuationToken
	}
	if strings.Join(got, "|") != strings.Join(expected(keys, "", ""), "|") {
		t.Errorf("under a small work bound: %v", got)
	}
}

// ---- headers, ranges, scope --------------------------------------------

func TestGet_HasNosniff_And416HasNoStaleLength(t *testing.T) {
	srv := rwServer(t)
	put(t, srv, "2026/a.txt", []byte("hello"))
	g := do(t, srv, signed(t, srv, http.MethodGet, "http://s3.example.org/photos/2026/a.txt"))
	if g.Code != 200 || g.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(g.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Errorf("headers: %d %v", g.Code, g.Header())
	}
	r := signed(t, srv, http.MethodGet, "http://s3.example.org/photos/2026/a.txt")
	r.Header.Set("Range", "bytes=9999-")
	r = resign(t, srv, r)
	w := do(t, srv, r)
	if w.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("got %d", w.Code)
	}
	if cl := w.Header().Get("Content-Length"); cl != "" && cl != itoa2(w.Body.Len()) {
		t.Errorf("Content-Length %s over a %d-byte error body (#21)", cl, w.Body.Len())
	}
}

func itoa2(n int) string { return strings.TrimSpace(strings.Join([]string{big(n)}, "")) }

func big(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for ; n > 0; n /= 10 {
		d = append([]byte{byte('0' + n%10)}, d...)
	}
	return string(d)
}

// resign signs again a request whose headers were changed after signed().
func resign(t *testing.T, srv *Server, r *http.Request) *http.Request {
	t.Helper()
	r.Header.Del("Authorization")
	sigv4.New("eu-west-1", "s3", sigv4.Credentials{AccessKeyID: testKeyID, SecretAccessKey: testSecret}).
		Sign(r, sigv4.HashSHA256(nil), srv.now())
	return r
}

func TestScope_IsEnforced(t *testing.T) {
	srv := rwServer(t)
	put(t, srv, "2026/a.txt", []byte("hello"))
	target := "http://s3.example.org/photos/2026/a.txt"
	sign := func(region, service string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.Host = "s3.example.org"
		sigv4.New(region, service, sigv4.Credentials{AccessKeyID: testKeyID, SecretAccessKey: testSecret}).
			Sign(r, sigv4.HashSHA256(nil), srv.now())
		return r
	}
	if w := do(t, srv, sign("eu-west-1", "s3")); w.Code != 200 {
		t.Fatalf("baseline: %d", w.Code)
	}
	if w := do(t, srv, sign("eu-west-1", "ec2")); w.Code != 403 {
		t.Errorf("another service's signature was honoured: %d", w.Code)
	}
	srv.Region = "us-east-1"
	if w := do(t, srv, sign("eu-west-1", "s3")); w.Code != 403 {
		t.Errorf("a signature for another region was honoured: %d", w.Code)
	}
	srv.Region = "eu-west-1"
	if w := do(t, srv, sign("eu-west-1", "s3")); w.Code != 200 {
		t.Errorf("the configured region is refused: %d", w.Code)
	}
	// A credential scope dated another day than the signed timestamp.
	srv.Region = ""
	r := sign("eu-west-1", "s3")
	day := srv.now().UTC().Format("20060102")
	other := srv.now().Add(-24 * time.Hour).UTC().Format("20060102")
	r.Header.Set("Authorization", strings.Replace(r.Header.Get("Authorization"), "/"+day+"/", "/"+other+"/", 1))
	if w := do(t, srv, r); w.Code != 403 {
		t.Errorf("a scope date that is not the signing day was honoured: %d", w.Code)
	}
}

func TestObjectPath_NeverLeavesTheBucket(t *testing.T) {
	for _, k := range []string{"a", "a/b", "../x", "a/../../x", "..", ".", "a/./b", "//x", "x\x00y", strings.Repeat("../", 50) + "etc"} {
		p := objectPath("photos", k)
		if p != "\x00invalid" && p != "/photos" && !strings.HasPrefix(p, "/photos/") {
			t.Errorf("%q -> %q escapes", k, p)
		}
		if validKey(k) && (p == "\x00invalid" || !strings.HasPrefix(p, "/photos/")) {
			t.Errorf("valid key %q maps to %q", k, p)
		}
	}
}

var _ = io.Discard
