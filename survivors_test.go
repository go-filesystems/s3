// SPDX-License-Identifier: BSD-3-Clause

package s3

import (
	"net/http"
	"strings"
	"testing"
)

// Guards that mutsweep found nothing holding: a subresource or a bad key on
// the mutating verbs other than PUT object must be refused, not acted on.
func TestMutatingVerbsRefuseSubresourcesAndBadKeys(t *testing.T) {
	srv := rwServer(t)
	put(t, srv, "keep", []byte("1"))
	cases := []struct {
		method, target string
		want           int
	}{
		{"DELETE", "/photos/keep?versionId=1", 501},
		{"DELETE", "/photos/keep?uploadId=u", 501},
		{"DELETE", "/photos/../keep", 400},
		{"DELETE", "/photos/a%5Cb", 400},
		{"PUT", "/newb?acl", 501},
		{"DELETE", "/photos?policy", 501},
		{"POST", "/photos?delete&versionId=1", 501},
	}
	for _, c := range cases {
		w := do(t, srv, signedBody(t, srv, c.method, "http://s3.example.org"+c.target, []byte("<Delete><Object><Key>keep</Key></Object></Delete>"), ""))
		if w.Code != c.want {
			t.Errorf("%s %s: got %d, want %d (%s)", c.method, c.target, w.Code, c.want, w.Body)
		}
	}
	if w := do(t, srv, signed(t, srv, http.MethodHead, "http://s3.example.org/photos/keep")); w.Code != 200 {
		t.Errorf("a refused request still deleted the object: %d", w.Code)
	}
	if w := do(t, srv, signed(t, srv, http.MethodHead, "http://s3.example.org/newb")); w.Code == 200 {
		t.Error("a refused bucket request created the bucket")
	}
}

func TestBucketNameRejectsControlCharacters(t *testing.T) {
	for _, n := range []string{"a\x01b", "a\x7fb", "a\nb"} {
		if validBucketName(n) {
			t.Errorf("%q accepted as a bucket name", n)
		}
	}
	if !validBucketName("good-bucket") {
		t.Error("a plain name was refused")
	}
}

func TestTokenLengthBounds(t *testing.T) {
	if _, ok := decodeToken(""); ok {
		t.Error("empty token accepted")
	}
	if _, ok := decodeToken(strings.Repeat("A", maxTokenBytes+1)); ok {
		t.Error("oversized token accepted")
	}
	if _, ok := decodeToken(encodeToken(listPos{lb: strings.Repeat("k", maxKeyBytes)})); !ok {
		t.Error("a token for a maximal key was refused")
	}
}

func TestReadOnlyBackendErrorIsReported(t *testing.T) {
	srv := rwServer(t)
	if w := put(t, srv, "x", []byte("1")); w.Code != 200 {
		t.Fatal(w.Code)
	}
	srv.ReadOnly = true
	if w := put(t, srv, "x", []byte("2")); w.Code != http.StatusForbidden {
		t.Errorf("got %d", w.Code)
	}
}
