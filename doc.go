// SPDX-License-Identifier: BSD-3-Clause

// Package s3 implements an S3-compatible object API over any
// [github.com/go-filesystems/interface.Filesystem], as an [net/http.Handler].
//
// Every driver in the family — ext4, xfs, btrfs, zfs, ntfs, fat32, exfat,
// hfsplus, apfs, iso9660, squashfs, ufs, ffs, uefi, oci — becomes something
// the AWS SDK, minio-go, rclone, a backup tool or a browser's fetch() can
// read and write, from a pure-Go binary with no cgo and no root.
//
// # Why S3 alongside the mounts
//
// [github.com/go-filesystems/nfs], /sftp and /webdav make a Filesystem
// MOUNTABLE. S3 is the opposite shape and that is the point: nothing mounts,
// nothing is a path on somebody's machine, and every operation is one HTTP
// request that can be authorised, logged, rate-limited and served from
// anywhere. It is what programs speak now — a backup tool, a container
// registry's storage, a data pipeline, a phone app — and none of them wants a
// mount.
//
// # A bucket is a top-level directory
//
// The mapping is the whole design decision, so it is worth stating plainly:
//
//	GET /                      the top-level DIRECTORIES, as buckets
//	GET /photos?list-type=2    the files under /photos, as keys
//	GET /photos/holiday.jpg    the file /photos/holiday.jpg
//
// A key is a path and a "directory" is a prefix, which is what S3 clients
// already believe: they display prefixes ending in the delimiter as folders.
// A driver whose root holds files rather than directories therefore has no
// buckets, and says so rather than inventing one.
//
// # What is here, and what is refused by name
//
// ListBuckets, HeadBucket, CreateBucket, DeleteBucket, ListObjectsV2 (with
// prefix, delimiter, max-keys and continuation), HeadObject, GetObject with
// Range, PutObject, DeleteObject and DeleteObjects.
//
// Writes (PutObject, DeleteObject, DeleteObjects, CreateBucket, DeleteBucket)
// are answered only when [Server.ReadOnly] is false; with the default, every
// mutating request is refused with 403 before any lookup, so a read-only
// export cannot be probed through them either. A write has these limits:
//
//   - the body must declare its length (no chunked transfer: 411) and is held
//     in memory, so it is refused above [Server.MaxPutBytes] (default 64 MiB,
//     413) from the header alone, before a byte is read;
//   - at most [Server.MaxConcurrentPuts] uploads run at once (default 4); the
//     next one gets 503 SlowDown;
//   - x-amz-content-sha256 and Content-MD5 are verified; aws-chunked
//     (STREAMING-*) payloads are NotImplemented;
//   - keys are validated: 1024 bytes of UTF-8, no control characters, no
//     backslash, no empty, "." or ".." segment;
//   - the write is NOT atomic: a crash can leave a partial object, because a
//     Filesystem offers no rename-over. Writes are serialised.
//
// Multipart upload is NOT here: it is a session across requests with its own
// storage of parts, and pretending otherwise would make a client's 5 GB upload
// fail at the end rather than at the start. A client that asks gets
// NotImplemented, which is what makes it fall back to a single PUT.
//
// Nor are versioning, ACLs, policies, lifecycle rules, replication, tagging or
// CopyObject: a Filesystem has nowhere to keep any of them, and answering
// "yes" to a policy nobody enforces is worse than answering "no".
//
// # Listing
//
// ListObjectsV2 is paged and bounded: max-keys is capped at 1000, the walk is
// lazy and key-ordered, prunes by prefix and by position, and stops after a
// fixed amount of directory work per request, returning a truncated page and a
// continuation token. A page may therefore hold fewer keys than max-keys while
// IsTruncated is true; a client must follow the token, as it must with S3. With
// a "/" delimiter, a directory is counted as one common prefix after reading
// only as far as its first key. The token is an exclusive lower bound on the
// key, base64-encoded and NOT authenticated: forging one lets a caller start
// anywhere in the listing it was already allowed to read, nothing more.
// ETags in a listing are those already computed; a listing never hashes file
// contents (HEAD and GET do, at most a few at a time).
//
// # Signatures and trust
//
// Requests are authenticated with AWS Signature Version 4, header or
// presigned, which is what every client sends. The credential scope must name
// service "s3", the signing day, and, when [Server.Region] is set, that
// region. Exports are READ-ONLY by default, following the rest of the family:
// most of what this is pointed at is a forensic or build artefact, and an
// accidental write to one is unrecoverable.
//
// Two limits of the model are deliberate and stated: any valid access key
// authorises every bucket (there is no per-key bucket allow-list), and path
// containment is lexical — a key cannot name ".." or a backslash, but a
// symbolic link inside the exported filesystem is followed by the driver if it
// supports them. Object responses carry X-Content-Type-Options: nosniff and a
// sandboxing Content-Security-Policy, since a stored file is served from the
// API's own origin.
package s3
