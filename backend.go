// SPDX-License-Identifier: BSD-3-Clause

package s3

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	filesystem "github.com/go-filesystems/interface"
)

// The mapping from a Filesystem to the S3 object model.
//
// It is kept behind this one type on purpose, rather than reached for from the
// HTTP handlers: the handlers then deal only in buckets, keys and errors, and
// the question "what is a bucket" is answered in exactly one place.

// A bucket is a top-level directory. See the package doc for why.
type bucket struct {
	name    string
	modTime time.Time
}

// object is what HEAD and a listing entry both need.
type object struct {
	key     string
	size    int64
	modTime time.Time
	etag    string
}

// store is the Filesystem seen as an object store.
type store struct {
	fsys filesystem.Filesystem
	// etags remembers what each object's ETag was, and for which size and
	// modification time: see objects.go.
	etags *etagCache
}

func (s store) buckets() ([]bucket, error) {
	entries, err := s.fsys.ListDir("/")
	if err != nil {
		return nil, err
	}
	var out []bucket
	for _, e := range entries {
		if !s.isDirPath("/" + e.Name()) {
			// A file at the root is not a bucket and is not reachable over
			// S3 at all. Said in the package doc rather than invented around.
			continue
		}
		if n := e.Name(); n != "." && n != ".." {
			out = append(out, bucket{name: n, modTime: s.modTimeOf("/" + n)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, nil
}

func (s store) hasBucket(name string) bool {
	if !validBucket(name) {
		return false
	}
	st, err := s.fsys.Stat("/" + name)
	return err == nil && isDirMode(st.Mode())
}

// head is HEAD of one object.
func (s store) head(bkt, key string, max int64) (object, error) {
	p := objectPath(bkt, key)
	st, err := s.fsys.Stat(p)
	if err != nil {
		return object{}, err
	}
	if isDirMode(st.Mode()) {
		// A directory is a PREFIX, not an object. Answering 200 for it makes
		// a client believe it can GET the bytes of a folder.
		return object{}, errNoSuchKeyErr
	}
	o := object{key: key, size: int64(st.Size()), modTime: s.modTimeOf(p)}
	// ⛔ The ETag is read from the CONTENT, not invented from the metadata.
	// It is the MD5 of a single-part object, and rclone and the AWS SDKs
	// compare it against what they received: an ETag that does not match the
	// bytes turns every download into a reported corruption. It is computed
	// once per version of the object, streamed: see objects.go.
	if etag, ok := s.etagFor(p, o.size, o.modTime, max); ok {
		o.etag = etag
	}
	return o, nil
}

// get returns the object's bytes as an io.ReaderAt, without reading them:
// from the driver's opened file when it has Opener, or, for a driver without
// one, from memory, which only an object of at most max bytes is allowed.
// Range is applied by the caller, because a Range that cannot be satisfied is
// a different S3 error from a missing key.
func (s store) get(bkt, key string, max int64) (io.ReaderAt, func(), object, error) {
	o, err := s.head(bkt, key, max)
	if err != nil {
		return nil, nil, object{}, err
	}
	r, done, err := s.open(objectPath(bkt, key), max)
	if err != nil {
		return nil, nil, object{}, err
	}
	return r, done, o, nil
}

// list walks a bucket, honouring prefix and delimiter the way S3 does.
//
// ⚠ The delimiter is NOT assumed to be "/". S3 allows any string, and a
// client that passes one and gets "/" behaviour sees a flat listing where it
// expected groups. The walk is therefore over full keys, with grouping applied
// afterwards -- which is also what makes an arbitrary delimiter work at all.
func (s store) list(bkt, prefix, delimiter string, from listPos, max int) (listResult, error) {
	w := &walker{s: s, bkt: bkt, prefix: prefix, delim: delimiter, from: from, max: max}
	return w.run()
}

func (s store) modTimeOf(p string) time.Time {
	// Contract relied on: a filesystem.Filesystem returns an untyped nil Stat
	// together with an error (every driver of this organisation does), and
	// modTimeFrom answers the epoch for nil.
	st, _ := s.fsys.Stat(p)
	return modTimeFrom(st)
}

func modTimeFrom(st filesystem.Stat) time.Time {
	if m, ok := st.(interface{ ModTime() time.Time }); ok {
		return m.ModTime().UTC()
	}
	// ⚠ Not every driver carries a modification time, and a listing still
	// needs a LastModified: the field is not optional in the schema and the
	// SDKs parse it. The epoch is used because it is obviously not a real
	// time, where time.Now() would look like a file that just changed and
	// make every sync tool copy everything, every run.
	return time.Unix(0, 0).UTC()
}

// ⛔⛔ DIRECTORY-NESS COMES FROM Stat().Mode(), NOT FROM DirEntry.FileType().
//
// FileType() is a uint8 with no meaning agreed across the family: fat32 passes
// the raw FAT attribute byte, where a directory is 0x10, while a Linux-shaped
// driver passes DT_DIR, which is 4. Measured rather than assumed -- a listing
// built on FileType() showed every fat32 directory as a file, and this server
// would then have had no buckets at all.
//
// Stat().Mode() IS portable: measured on fat32, a directory is 0x41ed and a
// file 0x81a4 -- S_IFDIR|0755 and S_IFREG|0644. The cost is one Stat per
// entry, which the walk was already paying for files.
const modeTypeMask, modeDir = 0xF000, 0x4000

func isDirMode(mode uint16) bool { return mode&modeTypeMask == modeDir }

// isDirPath asks the driver, because a DirEntry cannot answer portably.
func (s store) isDirPath(p string) bool {
	st, err := s.fsys.Stat(p)
	return err == nil && isDirMode(st.Mode())
}

// objectPath joins a bucket and key into a driver path, refusing anything that
// would climb out of the bucket.
//
// ⛔⛔ THIS IS THE ONE PLACE A KEY BECOMES A PATH, and a key is attacker-
// supplied. "../../etc/passwd" is a legal S3 key; path.Clean turns it into an
// escape. Cleaning FIRST and then rejecting a result that no longer starts
// with the bucket is what makes the check unfoolable by encoding: whatever the
// client wrote, the cleaned path either is inside the bucket or it is not.
func objectPath(bkt, key string) string {
	if strings.ContainsRune(key, 0) || strings.ContainsRune(bkt, 0) {
		return "\x00invalid"
	}
	p := path.Clean("/" + bkt + "/" + key)
	base := "/" + bkt
	if p != base && !strings.HasPrefix(p, base+"/") {
		return "\x00invalid" // no driver will open this, and every one errors
	}
	return p
}

// validBucket keeps a bucket name from being a path element of its own.
func validBucket(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 255 {
		return false
	}
	return !strings.ContainsAny(name, "/\\\x00")
}

// put writes one object, creating the directories its key implies. A key that
// is a directory, or one of whose parents is a file, is refused rather than
// replaced: S3 has no directories, and silently deleting a tree to store a
// file under its name would be data loss on a typo. The caller holds the write
// lock. The write is not atomic: the Filesystem interface has no rename-over.
func (s store) put(bkt, key string, body []byte) error {
	p := objectPath(bkt, key)
	if p == "\x00invalid" {
		return errNoSuchKeyErr
	}
	segs := strings.Split(key, "/")
	cur := "/" + bkt
	for _, seg := range segs[:len(segs)-1] {
		cur += "/" + seg
		st, err := s.fsys.Stat(cur)
		switch {
		case err == nil && isDirMode(st.Mode()):
		case err == nil:
			return errKeyIsPrefixErr
		case !notExist(err):
			return err
		default:
			if err := s.fsys.MkDir(cur, 0o755); err != nil {
				return err
			}
		}
	}
	if st, err := s.fsys.Stat(p); err == nil && isDirMode(st.Mode()) {
		return errKeyIsPrefixErr
	}
	return s.fsys.WriteFile(p, body, 0o644)
}

// remove deletes one object, and the directories that its removal leaves
// empty, up to but not including the bucket. A missing key is not an error.
func (s store) remove(bkt, key string) error {
	p := objectPath(bkt, key)
	if p == "\x00invalid" {
		return nil
	}
	st, err := s.fsys.Stat(p)
	if err != nil {
		if notExist(err) {
			return nil
		}
		return err
	}
	if isDirMode(st.Mode()) {
		return nil // a prefix is not an object
	}
	if err := s.fsys.DeleteFile(p); err != nil {
		return err
	}
	s.etags.drop(p)
	for dir := path.Dir(p); dir != "/"+bkt && dir != "/" && dir != "."; dir = path.Dir(dir) {
		entries, err := s.fsys.ListDir(dir)
		if err != nil {
			break
		}
		empty := true
		for _, e := range entries {
			if n := e.Name(); n != "." && n != ".." {
				empty = false
			}
		}
		if !empty || s.fsys.DeleteDir(dir) != nil {
			break
		}
	}
	return nil
}

// Sentinels the handlers translate into apiErrors.
var (
	errKeyIsPrefixErr = errors.New("s3: key collides with a prefix")
	errNoSuchKeyErr   = errors.New("s3: no such key")
	errTooLargeErr    = errors.New("s3: object larger than this server serves")
)

// notExist reports the errors a driver uses for "it is not there".
//
// ⛔⛔ THE DRIVERS DO NOT WRAP fs.ErrNotExist, SO errors.Is IS NOT ENOUGH.
// Measured on go-filesystems/fat32 v0.3.0:
//
//	fsys.Stat("/nope.txt")  ->  fat32: "/nope.txt" not found
//	errors.Is(err, fs.ErrNotExist)  ->  FALSE
//
// ⚠ AN EARLIER VERSION OF THIS COMMENT SAID WEBDAV ANSWERS 500 FOR THE SAME
// REASON. IT DOES NOT. Measured afterwards: GET of a missing file over
// go-filesystems/webdav answers 404, with the old fat32 and the new one alike.
// It tries errors.Is first and then falls back to a table of twelve message
// fragments -- "not found" among them. The claim came from reading the
// errors.Is switch and stopping before the fallback underneath it.
//
// What is true is worse in a quieter way, and webdav's own comment on that
// table says it: the table is "a *last* resort", the same twelve entries are
// duplicated in go-filesystems/nfs, and correctness depends on how each driver
// PHRASES its errors. This package had no such table, which is why a missing
// key surfaced here as InternalError rather than passing unnoticed.
//
// The real fix belongs in the drivers: "not found" should satisfy
// errors.Is(err, fs.ErrNotExist), and the interface package should say so.
// Until it does, this matches the message as well, because answering
// InternalError for a missing key makes an S3 client RETRY -- a 500 is
// retryable and a 404 is not, so the wrong code turns one missing object into
// a storm.
func notExist(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, fs.ErrNotExist) || errors.Is(err, errNoSuchKeyErr) {
		return true
	}
	return strings.HasSuffix(err.Error(), "not found")
}
