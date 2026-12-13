// SPDX-License-Identifier: BSD-3-Clause

package s3

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func FuzzParseAuthorization(f *testing.F) {
	f.Add("AWS4-HMAC-SHA256 Credential=AKID/20260923/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcd")
	f.Add("AWS4-HMAC-SHA256 ")
	f.Add("")
	f.Fuzz(func(t *testing.T, v string) {
		sc, hdrs, sig, ok := parseAuthorization(v)
		if ok && (sig == "" || len(hdrs) == 0 || sc.region == "" && sc.service == "" && sc.date == "") {
			t.Logf("accepted with empty parts: %q", v)
		}
	})
}

func FuzzParseCredential(f *testing.F) {
	f.Add("AKID/20260923/eu-west-1/s3/aws4_request")
	f.Add("////")
	f.Add("")
	f.Fuzz(func(t *testing.T, v string) { parseCredential(v) })
}

func FuzzAmzTime(f *testing.F) {
	f.Add("20260923T120000Z", "")
	f.Add("", "Wed, 23 Sep 2026 12:00:00 GMT")
	f.Add("0000", "x")
	f.Fuzz(func(t *testing.T, a, d string) { amzTime(a, d) })
}

func FuzzParseRange(f *testing.F) {
	for _, s := range []string{"bytes=0-0", "bytes=5-", "bytes=-5", "bytes=9-1", "bytes=0-1,3-4", "bytes=-0", "bytes=99999999999999999999-", "items=1-2", ""} {
		f.Add(s, int64(10))
	}
	f.Add("bytes=0-", int64(0))
	f.Fuzz(func(t *testing.T, v string, size int64) {
		if size < 0 {
			return
		}
		start, end, ok := parseRange(v, size)
		if ok && (start < 0 || start > end || end >= size) {
			t.Fatalf("parseRange(%q, %d) = %d, %d, true", v, size, start, end)
		}
	})
}

func FuzzDecodeToken(f *testing.F) {
	f.Add(encodeToken(listPos{lb: "a/b"}))
	f.Add("")
	f.Add("!!!")
	f.Fuzz(func(t *testing.T, tok string) {
		pos, ok := decodeToken(tok)
		if !ok {
			return
		}
		if again, ok := decodeToken(encodeToken(pos)); !ok || again != pos {
			t.Fatalf("token %q does not round-trip: %+v -> %+v", tok, pos, again)
		}
	})
}

func FuzzObjectKey(f *testing.F) {
	for _, s := range []string{"a", "a/b", "../x", "a/../b", "a//b", "a/", ".", "x\x00y", `a\b`, "é/ü", strings.Repeat("a/", 600)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, key string) {
		p := objectPath("bkt", key)
		if !validKey(key) {
			return
		}
		if !strings.HasPrefix(p, "/bkt/") || strings.Contains(p, "/../") || strings.HasSuffix(p, "/..") || strings.ContainsRune(p, 0) {
			t.Fatalf("valid key %q maps to %q", key, p)
		}
	})
}

func FuzzDeleteObjects(f *testing.F) {
	f.Add([]byte(`<Delete><Object><Key>a</Key></Object></Delete>`))
	f.Add([]byte(`<Delete><Quiet>true</Quiet></Delete>`))
	f.Add([]byte(`<Delete`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 4096 {
			return
		}
		srv := rwServer(t)
		r := signedBody(t, srv, http.MethodPost, "http://s3.example.org/photos?delete", body, "")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code >= 500 {
			t.Fatalf("server error %d on %q", w.Code, body)
		}
	})
}
