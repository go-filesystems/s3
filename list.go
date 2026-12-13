// SPDX-License-Identifier: BSD-3-Clause

package s3

import (
	"encoding/base64"
	"net/url"
	"sort"
	"strings"
)

// Listing walks the tree in key order, lazily, and stops as soon as a page is
// full or the work budget of the request is spent. The previous version
// collected and sorted EVERY key of the bucket for every page (audit S3-3).
//
// Order. S3 returns keys in lexicographic order of the whole key, and a
// directory "a" holds keys that start with "a/". The entries of a directory
// are therefore sorted as their key stems -- "a/" for a directory, "a" for a
// file -- which is what makes "a-b" come before "a/x" although the name "a"
// sorts before "a-b". A depth-first walk in that order yields keys in order.

const (
	// maxKeysCap is S3's own ceiling for max-keys.
	maxKeysCap = 1000
	// maxListWork bounds the directory entries one request may examine. A
	// prefix that matches nothing in a huge bucket used to be a whole-bucket
	// walk per request; now the page ends, truncated, with a token to resume.
	// A single directory is still read whole, so the bound is
	// max(maxListWork, entries of the widest directory on the path).
	defaultListWork = 10000
	// maxTokenBytes bounds a continuation token before it is decoded.
	maxTokenBytes = 4096
	// maxKeyBytes is S3's key limit.
	maxKeyBytes = 1024
)

// maxListWork is a variable only so a test can lower it.
var maxListWork = defaultListWork

// listPos is where a listing resumes: after the key lb, or, when group is
// set, after every key that starts with lb (a common prefix already returned).
type listPos struct {
	lb    string
	group bool
	set   bool
}

// skips reports whether a key is at or before the position.
func (p listPos) skips(key string) bool {
	if !p.set {
		return false
	}
	return key <= p.lb || (p.group && strings.HasPrefix(key, p.lb))
}

// skipsTree reports whether every key under the directory stem dir ("a/") is
// at or before the position.
func (p listPos) skipsTree(dir string) bool {
	if !p.set {
		return false
	}
	if p.group && strings.HasPrefix(dir, p.lb) {
		return true
	}
	return dir <= p.lb && !strings.HasPrefix(p.lb, dir)
}

// encodeToken makes the continuation token: opaque to clients, as S3's is.
// It is NOT authenticated: it is an exclusive lower bound, so a forged one can
// only make a client skip or repeat keys in its own listing.
func encodeToken(p listPos) string {
	kind := "k"
	if p.group {
		kind = "p"
	}
	return base64.RawURLEncoding.EncodeToString([]byte(kind + p.lb))
}

// decodeToken is the inverse, refusing anything that is not a token this
// server could have made.
func decodeToken(tok string) (listPos, bool) {
	// The bound is on the DECODED length below: a token longer than
	// maxTokenBytes cannot decode to fewer than maxKeyBytes+2 bytes, and an
	// empty one decodes to nothing.
	b, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(b) == 0 || len(b) > maxKeyBytes+1 {
		return listPos{}, false
	}
	switch b[0] {
	case 'k':
		return listPos{lb: string(b[1:]), set: true}, true
	case 'p':
		return listPos{lb: string(b[1:]), group: true, set: true}, true
	}
	return listPos{}, false
}

type listResult struct {
	contents []object
	prefixes []string
	trunc    bool
	next     listPos
}

type walker struct {
	s      store
	bkt    string
	prefix string
	delim  string
	from   listPos
	max    int

	res      listResult
	pos      listPos // everything up to here is done
	work     int
	stop     bool
	curGroup string
	inGroup  bool
	// groupDir is the directory being read only to learn that it holds a key,
	// so that its common prefix can be reported without reading all of it.
	groupDir string
	pruned   bool
}

func (w *walker) run() (listResult, error) {
	w.pos = w.from
	if w.max <= 0 {
		return w.res, nil
	}
	if err := w.dir(""); err != nil {
		return listResult{}, err
	}
	if w.res.trunc {
		w.res.next = w.pos
	}
	return w.res, nil
}

// dir walks one directory; rel is "" or ends with "/".
func (w *walker) dir(rel string) error {
	entries, err := w.s.fsys.ListDir(objectPath(w.bkt, strings.TrimSuffix(rel, "/")))
	if err != nil {
		return err
	}
	type item struct {
		name string
		stem string
		dir  bool
		o    object
	}
	items := make([]item, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if name == "." || name == ".." || name == "" || strings.ContainsAny(name, "/\x00") {
			continue
		}
		p := objectPath(w.bkt, rel+name)
		st, err := w.s.fsys.Stat(p)
		if err != nil {
			continue // vanished between the listing and the stat
		}
		it := item{name: name, stem: rel + name}
		if isDirMode(st.Mode()) {
			it.dir = true
			it.stem += "/"
		} else {
			it.o = object{key: rel + name, size: int64(st.Size()), modTime: modTimeFrom(st)}
		}
		items = append(items, it)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].stem < items[j].stem })

	for _, it := range items {
		if w.stop || w.pruned {
			return nil
		}
		// Every key from here on, in this directory and in the ones still
		// to be walked, sorts after the prefix range: nothing is left to find.
		if w.prefix != "" && it.stem > w.prefix && !strings.HasPrefix(it.stem, w.prefix) {
			w.stop = true
			return nil
		}
		// Work is charged as entries are consumed, not when the directory is
		// read: the read is paid once per request whatever the page holds, and
		// charging it up front ended every page after its first key.
		// Entries at or before the resume position are read again but are not
		// work this page has to account for, or the Nth page would spend its
		// budget skipping what the previous pages returned.
		if (it.dir && !w.from.skipsTree(it.stem)) || (!it.dir && !w.from.skips(it.o.key)) {
			w.work++
		}
		// Budget spent, and the position has moved since the request began,
		// so resuming from it makes progress.
		if w.work > maxListWork && w.pos != w.from {
			w.res.trunc, w.stop = true, true
			return nil
		}
		if it.dir {
			if !strings.HasPrefix(it.stem, w.prefix) && !strings.HasPrefix(w.prefix, it.stem) {
				continue
			}
			if w.from.skipsTree(it.stem) {
				continue
			}
			if err := w.enter(it.stem); err != nil {
				return err
			}
			continue
		}
		w.file(it.o)
	}
	return nil
}

// enter walks a directory. With delimiter "/" and a directory that is itself
// below the prefix, it is one common prefix whatever it holds, so it is read
// only until a key is found.
func (w *walker) enter(stem string) error {
	if w.delim == "/" && w.groupDir == "" && len(stem) > len(w.prefix) && strings.HasPrefix(stem, w.prefix) {
		w.groupDir = stem
		err := w.dir(stem)
		w.groupDir, w.pruned = "", false
		if err == nil && !w.stop {
			w.markDone(stem)
		}
		return err
	}
	err := w.dir(stem)
	if err == nil && !w.stop && w.groupDir == "" {
		w.markDone(stem)
	}
	return err
}

// markDone records a directory read to its end as done.
func (w *walker) markDone(stem string) {
	if w.pos.set && w.pos.group && w.pos.lb == w.curGroup && strings.HasPrefix(stem, w.curGroup) {
		return
	}
	if strings.HasPrefix(stem, w.prefix) || strings.HasPrefix(w.prefix, stem) {
		w.pos = listPos{lb: stem, group: true, set: true}
	}
}

func (w *walker) file(o object) {
	key := o.key
	if w.from.skips(key) {
		return
	}
	if !strings.HasPrefix(key, w.prefix) {
		w.pos = listPos{lb: key, set: true}
		return
	}
	if w.delim != "" {
		rest := key[len(w.prefix):]
		if i := strings.Index(rest, w.delim); i >= 0 {
			cp := w.prefix + rest[:i+len(w.delim)]
			if w.inGroup && cp == w.curGroup {
				if w.groupDir != "" {
					w.pruned = true
				}
				return
			}
			// S3 drops a common prefix that is not after StartAfter.
			if w.from.set && !w.from.group && cp <= w.from.lb {
				w.curGroup, w.inGroup = cp, true
				return
			}
			if len(w.res.contents)+len(w.res.prefixes) >= w.max {
				w.res.trunc, w.stop = true, true
				return
			}
			w.res.prefixes = append(w.res.prefixes, cp)
			w.curGroup, w.inGroup = cp, true
			w.pos = listPos{lb: cp, group: true, set: true}
			if w.groupDir != "" {
				w.pruned = true
			}
			return
		}
	}
	if len(w.res.contents)+len(w.res.prefixes) >= w.max {
		w.res.trunc, w.stop = true, true
		return
	}
	w.res.contents = append(w.res.contents, o)
	w.pos = listPos{lb: key, set: true}
}

// urlEncode is encoding-type=url: S3 percent-encodes everything but "/".
func urlEncode(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "%2F", "/")
}
