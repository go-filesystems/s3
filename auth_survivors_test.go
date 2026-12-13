package s3

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-volumes/s3/sigv4"
)

// presignedAt builds a presigned GET the way a client does, with every part
// of the scope under the caller's control.
func presignedAt(srv *Server, key, secret, region, service string, at time.Time, expires string, edit func(url.Values)) *http.Request {
	q := url.Values{}
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-Amz-Credential", key+"/"+at.UTC().Format("20060102")+"/"+region+"/"+service+"/aws4_request")
	q.Set("X-Amz-Date", at.UTC().Format("20060102T150405Z"))
	q.Set("X-Amz-Expires", expires)
	q.Set("X-Amz-SignedHeaders", "host")
	if edit != nil {
		edit(q)
	}
	probe := httptest.NewRequest(http.MethodGet, "http://s3.example.org/photos/a.txt?"+q.Encode(), nil)
	probe.Host = "s3.example.org"
	sig := sigv4.New(region, service, sigv4.Credentials{AccessKeyID: key, SecretAccessKey: secret}).
		SignRaw(probe, "UNSIGNED-PAYLOAD", at)
	q.Set("X-Amz-Signature", sig.Signature)
	r := httptest.NewRequest(http.MethodGet, "http://s3.example.org/photos/a.txt?"+q.Encode(), nil)
	r.Host = "s3.example.org"
	return r
}

func TestAuth_EveryRefusalSaysWhichRefusal(t *testing.T) {
	srv := rwServer(t)
	put(t, srv, "a.txt", []byte("hello"))
	now := srv.now()
	ok := func(r *http.Request) *http.Request { return r }

	garbage := signed(t, srv, http.MethodGet, "http://s3.example.org/photos/a.txt")
	garbage.Header.Set("Authorization", "AWS4-HMAC-SHA256 nonsense")
	badDate := signed(t, srv, http.MethodGet, "http://s3.example.org/photos/a.txt")
	badDate.Header.Set("x-amz-date", "yesterday")

	cases := []struct {
		name string
		r    *http.Request
		code int
		text string
	}{
		{"valid presigned", ok(presignedAt(srv, testKeyID, testSecret, "eu-west-1", "s3", now, "60", nil)), 200, ""},
		{"unparseable header", garbage, 400, "InvalidRequest"},
		{"unparseable x-amz-date", badDate, 400, "InvalidRequest"},
		{"presigned bad credential", presignedAt(srv, testKeyID, testSecret, "eu-west-1", "s3", now, "60",
			func(q url.Values) { q.Set("X-Amz-Credential", "only/three/parts") }), 400, "InvalidRequest"},
		{"presigned bad date", presignedAt(srv, testKeyID, testSecret, "eu-west-1", "s3", now, "60",
			func(q url.Values) { q.Set("X-Amz-Date", "not-a-date") }), 400, "InvalidRequest"},
		{"presigned bad expires", presignedAt(srv, testKeyID, testSecret, "eu-west-1", "s3", now, "forever", nil), 400, "InvalidRequest"},
		{"presigned expires too long", presignedAt(srv, testKeyID, testSecret, "eu-west-1", "s3", now, "604801", nil), 400, "InvalidRequest"},
		{"presigned expired", presignedAt(srv, testKeyID, testSecret, "eu-west-1", "s3", now.Add(-2*time.Hour), "60", nil), 403, "expired"},
		{"presigned from the future", presignedAt(srv, testKeyID, testSecret, "eu-west-1", "s3", now.Add(2*time.Hour), "60", nil), 403, "expired"},
		{"presigned unknown key", presignedAt(srv, "AKIAUNKNOWNUNKNOWN0", "", "eu-west-1", "s3", now, "60", nil), 403, "SignatureDoesNotMatch"},
		{"presigned other service", presignedAt(srv, testKeyID, testSecret, "eu-west-1", "ec2", now, "60", nil), 403, "SignatureDoesNotMatch"},
		{"presigned wrong secret", presignedAt(srv, testKeyID, "not-the-secret", "eu-west-1", "s3", now, "60", nil), 403, "SignatureDoesNotMatch"},
	}
	for _, c := range cases {
		w := do(t, srv, c.r)
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.text) {
			t.Errorf("%s: got %d %q, want %d %q", c.name, w.Code, w.Body.String(), c.code, c.text)
		}
	}

	// A presigned URL for another region carries a valid signature: only the
	// scope check refuses it.
	srv.Region = "us-east-1"
	if w := do(t, srv, presignedAt(srv, testKeyID, testSecret, "eu-west-1", "s3", now, "60", nil)); w.Code != 403 {
		t.Errorf("presigned for another region: %d", w.Code)
	}
}

func TestParseCredential_ExactShape(t *testing.T) {
	sc, ok := parseCredential("AK/20260102/eu-west-1/s3/aws4_request")
	if !ok || sc != (credentialScope{accessKeyID: "AK", date: "20260102", region: "eu-west-1", service: "s3"}) {
		t.Errorf("valid credential: %+v %v", sc, ok)
	}
	for _, bad := range []string{"", "AK", "AK/d/r/s", "AK/d/r/s/aws4_request/extra", "AK/d/r/s/aws4_requesT", "AK/d/r/s/x"} {
		if _, ok := parseCredential(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestParseAuthorization_NeedsItsScheme(t *testing.T) {
	good := "Credential=AK/20260102/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc"
	sc, hdr, sig, ok := parseAuthorization("AWS4-HMAC-SHA256 " + good)
	if !ok || sc.accessKeyID != "AK" || len(hdr) != 2 || sig != "abc" {
		t.Fatalf("valid header: %+v %v %q %v", sc, hdr, sig, ok)
	}
	for _, scheme := range []string{"AWS4-HMAC-SHA255 ", "Basic-HMAC-SHA256- ", "AWS4-HMAC-SHA256", "aws4-hmac-sha256 ", ""} {
		if _, _, _, ok := parseAuthorization(scheme + good); ok {
			t.Errorf("scheme %q was accepted", scheme)
		}
	}
	for _, missing := range []string{
		"SignedHeaders=host, Signature=abc",
		"Credential=AK/20260102/eu-west-1/s3/aws4_request, Signature=abc",
		"Credential=AK/20260102/eu-west-1/s3/aws4_request, SignedHeaders=host",
	} {
		if _, _, _, ok := parseAuthorization("AWS4-HMAC-SHA256 " + missing); ok {
			t.Errorf("%q was accepted", missing)
		}
	}
}
