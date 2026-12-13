// SPDX-License-Identifier: BSD-3-Clause

package s3

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

// The write path. Every entry point is behind Server.ReadOnly, which is
// checked BEFORE anything is read from the request: a read-only export must
// not even buffer the body of a refused upload.

const (
	defaultMaxPut     = 64 << 20 // 64 MiB: the body is held in memory, see below
	defaultPutSlots   = 4        // concurrent uploads, so memory is slots * MaxPutBytes
	maxDeleteBody     = 1 << 20  // a 1000-key Delete request is ~100 KiB
	maxDeleteKeys     = 1000     // S3's own limit
	maxBucketBody     = 64 << 10 // CreateBucket's optional configuration
	unsignedPayload   = "UNSIGNED-PAYLOAD"
	emptyPayloadSHA   = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	streamingPayloadP = "STREAMING-"
)

// maxPut is MaxPutBytes or its default.
func (s *Server) maxPut() int64 {
	if s.MaxPutBytes > 0 {
		return s.MaxPutBytes
	}
	return defaultMaxPut
}

func (s *Server) slots() chan struct{} {
	s.slotsOnce.Do(func() {
		n := s.MaxConcurrentPuts
		if n <= 0 {
			n = defaultPutSlots
		}
		s.putSlots = make(chan struct{}, n)
	})
	return s.putSlots
}

// validKey is the check a key must pass to be WRITTEN. Reading is already safe
// by construction (objectPath), but a write creates directories, and a key
// that is an empty, "." or ".." segment, or ends in "/", would either escape,
// collide or create something no S3 client could name again.
func validKey(key string) bool {
	if key == "" || len(key) > maxKeyBytes || !utf8.ValidString(key) {
		return false
	}
	for _, r := range key {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return false
		}
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// allowedQuery reports whether every query parameter is one this operation
// understands. ⛔ A PUT /bucket/key?acl or ?tagging or ?uploadId=... must not
// be handled as "overwrite the object with this body": that is how a request
// for a feature this server lacks destroys data.
func allowedQuery(q url.Values, allowed ...string) bool {
	for k := range q {
		if strings.HasPrefix(k, "X-Amz-") || k == "x-id" {
			continue
		}
		ok := false
		for _, a := range allowed {
			if k == a {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// readBody reads a request body of at most limit bytes into memory and checks
// it against the digests the client sent.
func readBody(r *http.Request, limit int64) ([]byte, apiError) {
	if r.ContentLength < 0 {
		return nil, errMissingLength
	}
	if r.ContentLength > limit {
		return nil, errEntityTooLarge
	}
	want := r.Header.Get("x-amz-content-sha256")
	if strings.HasPrefix(want, streamingPayloadP) {
		// aws-chunked uploads sign every chunk; accepting the framing without
		// checking it would store the framing in the object.
		return nil, errNotImplemented
	}
	if want == "" {
		want = emptyPayloadSHA
		if r.URL.Query().Get("X-Amz-Signature") != "" {
			want = unsignedPayload
		}
	}
	// The buffer grows with what actually arrives: the claimed length is the
	// client's word and never sizes an allocation.
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, limit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, errEntityTooLarge
		}
		return nil, errIncompleteBody
	}
	// Shorter or longer than it said is a framing error, not another file.
	if int64(len(body)) != r.ContentLength {
		return nil, errIncompleteBody
	}
	if want != unsignedPayload {
		sum := sha256.Sum256(body)
		got := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(want))) != 1 {
			return nil, errContentSHA
		}
	}
	if md := r.Header.Get("Content-MD5"); md != "" {
		raw, err := base64.StdEncoding.DecodeString(md)
		if err != nil || len(raw) != md5.Size {
			return nil, errInvalidDigest
		}
		sum := md5.Sum(body)
		if subtle.ConstantTimeCompare(raw, sum[:]) != 1 {
			return nil, errBadDigest
		}
	}
	return body, apiError{}
}

// writable answers the ReadOnly gate for every mutating request.
func (s *Server) writable(w http.ResponseWriter, r *http.Request) bool {
	if s.ReadOnly {
		writeError(w, r, errReadOnly)
		return false
	}
	return true
}

func isReadOnlyErr(err error) bool {
	return err != nil && (errors.Is(err, fs.ErrPermission) || strings.Contains(strings.ToLower(err.Error()), "read-only"))
}

func (s *Server) writeFailure(err error) apiError {
	if isReadOnlyErr(err) {
		return errReadOnly
	}
	return errorFor(err, errInternal)
}

// putObject is PutObject. The whole body is held in memory, because the
// Filesystem interface has no streaming write; it is therefore bounded by
// MaxPutBytes and by a fixed number of uploads in flight.
func (s *Server) putObject(w http.ResponseWriter, r *http.Request, bkt, key string) {
	if !allowedQuery(r.URL.Query()) || r.Header.Get("x-amz-copy-source") != "" {
		writeError(w, r, errNotImplemented)
		return
	}
	if !validKey(key) {
		writeError(w, r, errInvalidKey)
		return
	}
	select {
	case s.slots() <- struct{}{}:
		defer func() { <-s.slots() }()
	default:
		writeError(w, r, errSlowDown)
		return
	}
	body, e := readBody(r, s.maxPut())
	if e.code != "" {
		writeError(w, r, e)
		return
	}
	sum := md5.Sum(body)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`

	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := objectPath(bkt, key)
	if err := s.store.put(bkt, key, body); err != nil {
		if errors.Is(err, errKeyIsPrefixErr) {
			writeError(w, r, errKeyIsPrefix)
			return
		}
		writeError(w, r, s.writeFailure(err))
		return
	}
	s.store.etags.drop(p)
	if st, err := s.store.fsys.Stat(p); err == nil {
		s.store.etags.put(p, etagEntry{size: int64(st.Size()), modTime: modTimeFrom(st), etag: etag, hashed: true})
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("x-amz-request-id", requestID(r))
	w.WriteHeader(http.StatusOK)
}

// deleteObject is DeleteObject: idempotent, as S3's is.
func (s *Server) deleteObject(w http.ResponseWriter, r *http.Request, bkt, key string) {
	if !allowedQuery(r.URL.Query()) {
		writeError(w, r, errNotImplemented)
		return
	}
	if !validKey(key) {
		writeError(w, r, errInvalidKey)
		return
	}
	s.wmu.Lock()
	err := s.store.remove(bkt, key)
	s.wmu.Unlock()
	if err != nil {
		writeError(w, r, s.writeFailure(err))
		return
	}
	w.Header().Set("x-amz-request-id", requestID(r))
	w.WriteHeader(http.StatusNoContent)
}

// deleteObjects is DeleteObjects: POST /bucket?delete.
func (s *Server) deleteObjects(w http.ResponseWriter, r *http.Request, bkt string) {
	body, e := readBody(r, maxDeleteBody)
	if e.code != "" {
		if e == errEntityTooLarge {
			e = errMalformedXML
		}
		writeError(w, r, e)
		return
	}
	var req deleteRequest
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = true
	if err := dec.Decode(&req); err != nil || len(req.Objects) == 0 || len(req.Objects) > maxDeleteKeys {
		writeError(w, r, errMalformedXML)
		return
	}
	out := deleteResult{NS: s3NS}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	for _, o := range req.Objects {
		if !validKey(o.Key) {
			out.Errors = append(out.Errors, deleteErrorX{Key: o.Key, Code: errInvalidKey.code, Message: errInvalidKey.message})
			continue
		}
		if err := s.store.remove(bkt, o.Key); err != nil {
			ae := s.writeFailure(err)
			out.Errors = append(out.Errors, deleteErrorX{Key: o.Key, Code: ae.code, Message: ae.message})
			continue
		}
		if !req.Quiet {
			out.Deleted = append(out.Deleted, deletedX{Key: o.Key})
		}
	}
	writeXML(w, r, http.StatusOK, out)
}

// createBucket is CreateBucket: a new top-level directory.
func (s *Server) createBucket(w http.ResponseWriter, r *http.Request, bkt string) {
	if !allowedQuery(r.URL.Query()) {
		writeError(w, r, errNotImplemented)
		return
	}
	if !validBucketName(bkt) {
		writeError(w, r, errInvalidArgument)
		return
	}
	if _, e := readBody(r, maxBucketBody); e.code != "" {
		writeError(w, r, e)
		return
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.store.hasBucket(bkt) {
		writeError(w, r, errBucketExists)
		return
	}
	if err := s.store.fsys.MkDir("/"+bkt, 0o755); err != nil {
		writeError(w, r, s.writeFailure(err))
		return
	}
	w.Header().Set("Location", "/"+bkt)
	w.Header().Set("x-amz-request-id", requestID(r))
	w.WriteHeader(http.StatusOK)
}

// deleteBucket is DeleteBucket: only an empty one.
func (s *Server) deleteBucket(w http.ResponseWriter, r *http.Request, bkt string) {
	if !allowedQuery(r.URL.Query()) {
		writeError(w, r, errNotImplemented)
		return
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	entries, err := s.store.fsys.ListDir("/" + bkt)
	if err != nil {
		writeError(w, r, s.writeFailure(err))
		return
	}
	for _, e := range entries {
		if n := e.Name(); n != "." && n != ".." {
			writeError(w, r, errBucketNotEmpty)
			return
		}
	}
	if err := s.store.fsys.DeleteDir("/" + bkt); err != nil {
		writeError(w, r, s.writeFailure(err))
		return
	}
	w.Header().Set("x-amz-request-id", requestID(r))
	w.WriteHeader(http.StatusNoContent)
}

// validBucketName is validBucket plus the control characters a new directory
// must not carry.
func validBucketName(name string) bool {
	if !validBucket(name) || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
