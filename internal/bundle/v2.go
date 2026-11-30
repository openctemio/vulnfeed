package bundle

// Bundle format v2 (OpenCTEM RFC-070): the same records as v1, in
// content-addressed gzip JSON Lines chunks split by record id, listed in a
// signed manifest per kind and a signed pointer. It is written next to the
// v1 files for one release and read by the SDK's bundle consumer.
//
// Layout note: a build writes the chunks and the UNSIGNED v2 manifests
// (snapshot.v2.manifest.json, delta.v2.manifest.json); the signing step
// wraps them in DSSE envelopes and writes the signed pointer, because the
// pointer pins the digest of each signed manifest.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	sdkbundle "github.com/openctemio/contract/transfer/bundle"

	"github.com/openctemio/vulnfeed/internal/dsse"
	"github.com/openctemio/vulnfeed/internal/model"
)

// FeedV2 is the feed name of the v2 bundle (its DSSE payload types).
const FeedV2 = "vulnfeed"

// V2 file names of unsigned payloads (the signed ones are the SDK's
// sdkbundle.ManifestFile and sdkbundle.PointerFile).
const (
	unsignedSnapshotV2 = "snapshot.v2.manifest.json"
	unsignedDeltaV2    = "delta.v2.manifest.json"
)

// V2Meta is the manifest's meta block: what v1 keeps beside its file list.
type V2Meta struct {
	Sources   []Source  `json:"sources"`
	Stats     Stats     `json:"stats"`
	Collector Collector `json:"collector"`
}

// rawSigner "signs" by returning the payload: the writer then stores the
// unsigned manifest, which the signing step wraps later.
type rawSigner struct{}

func (rawSigner) Sign(_ string, payload []byte) ([]byte, error) { return payload, nil }

func unsignedName(kind string) string {
	if kind == KindDelta {
		return unsignedDeltaV2
	}
	return unsignedSnapshotV2
}

// recordLine is one record as one JSON line (no HTML escaping, like v1).
func recordLine(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// rangeID is the record id of a range: "<vuln>#<digest of the range>".
// '#' sorts before every character a vulnerability id holds, so the ranges
// of one vulnerability stay together; the digest makes the id (and so the
// chunk boundary) independent of the other ranges of the vulnerability.
func rangeID(r model.Range) string {
	sum := sha256.Sum256([]byte(rangeKey(r)))
	return r.Vuln + "#" + hex.EncodeToString(sum[:8])
}

// ChunkRecords is the most records a v2 chunk holds: the cap of every
// deployed platform importer (20000 records). A chunk never exceeds it.
const ChunkRecords = 20000

// ChunkTargetRecords is the average records per v2 chunk. A chunk ends at
// a content-defined boundary (a hash of the record id), so inserting or
// removing a record changes only the chunk that holds it, and the chunks
// of unchanged records keep their digests from release to release. The
// platform skips a chunk it already applied, so stable boundaries are what
// make a snapshot cost the records that changed, not the whole catalog.
// With the cap at 2.5x the target, about 10% of chunks end at the cap; the
// next natural boundary re-aligns the chunks after them. A GitHub release
// holds at most 1000 assets and every chunk is one asset: the 2.8 million
// records of a full snapshot are about 300 chunks.
const ChunkTargetRecords = 8000

// chunkTarget and chunkMax are ChunkTargetRecords and ChunkRecords; tests
// lower them to exercise splitting on small inputs.
var (
	chunkTarget = ChunkTargetRecords
	chunkMax    = ChunkRecords
)

// MaxAssets is the most files a build may write into one release
// directory. GitHub refuses the 1001st asset; failing the build at 600
// leaves room and surfaces growth before the publish step.
const MaxAssets = 600

// CheckAssetCount fails when dir holds more than MaxAssets files.
func CheckAssetCount(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	n := 0
	for _, e := range ents {
		if e.Type().IsRegular() {
			n++
		}
	}
	if n > MaxAssets {
		return fmt.Errorf("release holds %d files, more than %d: raise ChunkTargetRecords (and ChunkRecords with the importer's chunk record cap) before GitHub's 1000-asset cap stops the publish", n, MaxAssets)
	}
	return nil
}

func writeKindV2(dir, kind string, s *Snapshot, ids []string, base uint64, now time.Time, meta V2Meta) error {
	w, err := sdkbundle.NewWriter(dir, sdkbundle.WriterOptions{Feed: FeedV2, Sequence: s.Sequence, Kind: kind, BaseSequence: base, TargetRecords: chunkTarget, MaxRecords: chunkMax})
	if err != nil {
		return err
	}
	add := func(id string, v any) error {
		line, err := recordLine(v)
		if err != nil {
			return err
		}
		return w.Add(id, line)
	}
	if err := w.Stream("products"); err != nil {
		return err
	}
	for _, p := range s.usedProducts(ids) {
		if err := add(p.Key, p); err != nil {
			return err
		}
	}
	if err := w.Stream("vulns"); err != nil {
		return err
	}
	for _, id := range ids {
		if err := add(id, s.Vulns[id]); err != nil {
			return err
		}
	}
	if err := w.Stream("ranges"); err != nil {
		return err
	}
	for _, id := range ids {
		type kr struct {
			id string
			r  model.Range
		}
		rs := make([]kr, 0, len(s.Ranges[id]))
		for _, r := range s.Ranges[id] {
			rs = append(rs, kr{rangeID(r), r})
		}
		sort.Slice(rs, func(i, j int) bool { return rs[i].id < rs[j].id })
		for _, x := range rs {
			if err := add(x.id, x.r); err != nil {
				return err
			}
		}
	}
	rawMeta, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	_, _, err = w.Finish(rawMeta, now, now.Add(Validity), rawSigner{})
	if err != nil {
		return err
	}
	// Finish wrote the payload under the signed name; keep it as unsigned.
	return os.Rename(filepath.Join(dir, sdkbundle.ManifestFile(kind)), filepath.Join(dir, unsignedName(kind)))
}

// WriteV2 writes the v2 chunks and unsigned manifests of next (and of the
// delta from prev when prev is not nil) into dir, next to the v1 files.
// snap and delta are the v1 manifests of the same build (stats, sources).
func WriteV2(dir string, prev, next *Snapshot, snap, delta *Manifest) error {
	meta := func(m *Manifest) V2Meta { return V2Meta{Sources: m.Sources, Stats: m.Stats, Collector: m.Collector} }
	if err := writeKindV2(dir, KindSnapshot, next, next.sortedIDs(), 0, snap.CreatedAt, meta(snap)); err != nil {
		return fmt.Errorf("bundle v2 snapshot: %w", err)
	}
	if prev != nil && delta != nil {
		ids, _, _ := Changed(prev, next)
		if err := writeKindV2(dir, KindDelta, next, ids, prev.Sequence, delta.CreatedAt, meta(delta)); err != nil {
			return fmt.Errorf("bundle v2 delta: %w", err)
		}
	}
	return nil
}

// signV2 signs the unsigned v2 manifests in dir and writes the signed
// pointer. The key and key set were already checked by Sign.
func signV2(dir string, priv ed25519.PrivateKey) error {
	signer := sdkbundle.Ed25519Signer{Key: priv}
	var ptr sdkbundle.Pointer
	for _, kind := range []string{KindSnapshot, KindDelta} {
		payload, err := os.ReadFile(filepath.Join(dir, unsignedName(kind)))
		if errors.Is(err, os.ErrNotExist) && kind == KindDelta {
			continue
		}
		if err != nil {
			return err
		}
		var m sdkbundle.Manifest
		if err := json.Unmarshal(payload, &m); err != nil {
			return fmt.Errorf("%s: %w", unsignedName(kind), err)
		}
		env, err := signer.Sign(sdkbundle.ManifestPayloadType(FeedV2), payload)
		if err != nil {
			return err
		}
		name := sdkbundle.ManifestFile(kind)
		if err := os.WriteFile(filepath.Join(dir, name), env, 0o644); err != nil {
			return err
		}
		sum := sha256.Sum256(env)
		ref := sdkbundle.FileRef{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(env))}
		if kind == KindSnapshot {
			ptr = sdkbundle.Pointer{Feed: FeedV2, Sequence: m.Sequence, Snapshot: ref, CreatedAt: m.CreatedAt, ExpiresAt: m.ExpiresAt}
		} else {
			ptr.Delta, ptr.BaseSequence = &ref, m.BaseSequence
		}
		if err := os.Remove(filepath.Join(dir, unsignedName(kind))); err != nil {
			return err
		}
	}
	if ptr.Sequence == 0 {
		return errors.New("no v2 snapshot manifest to sign")
	}
	return sdkbundle.WritePointer(dir, ptr, signer)
}

// HasV2 reports whether dir holds a signed v2 pointer.
func HasV2(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, sdkbundle.PointerFile))
	return err == nil
}

// VerifyV2 checks the v2 files of dir the way the SDK consumer does: the
// pointer and manifests against the key set's keys, the manifests against
// the digests the pointer pins, and every chunk against its manifest entry.
func VerifyV2(dir string, ks *dsse.KeySet, now time.Time) error {
	var pubs []ed25519.PublicKey
	for _, k := range ks.Keys {
		pub, err := k.Decode()
		if err != nil {
			return err
		}
		pubs = append(pubs, pub)
	}
	ver := sdkbundle.NewEd25519Verifier(pubs...)
	read := func(name string, max int64) ([]byte, error) { return readCapped(filepath.Join(dir, name), max) }
	raw, err := read(sdkbundle.PointerFile, MaxManifestBytes)
	if err != nil {
		return err
	}
	payload, err := ver.Verify(raw, sdkbundle.PointerPayloadType(FeedV2))
	if err != nil {
		return fmt.Errorf("v2 pointer: %w", err)
	}
	var ptr sdkbundle.Pointer
	if err := dsse.DecodeStrict(payload, &ptr); err != nil {
		return fmt.Errorf("v2 pointer: %w", err)
	}
	if err := ptr.Validate(FeedV2, now, sdkbundle.Limits{}); err != nil {
		return err
	}
	refs := []sdkbundle.FileRef{ptr.Snapshot}
	if ptr.Delta != nil {
		refs = append(refs, *ptr.Delta)
	}
	for _, ref := range refs {
		env, err := read(ref.Name, MaxManifestBytes)
		if err != nil {
			return err
		}
		if sum := sha256.Sum256(env); int64(len(env)) != ref.Size || hex.EncodeToString(sum[:]) != ref.SHA256 {
			return fmt.Errorf("v2 %s does not match the pointer", ref.Name)
		}
		mp, err := ver.Verify(env, sdkbundle.ManifestPayloadType(FeedV2))
		if err != nil {
			return fmt.Errorf("v2 %s: %w", ref.Name, err)
		}
		var m sdkbundle.Manifest
		if err := dsse.DecodeStrict(mp, &m); err != nil {
			return fmt.Errorf("v2 %s: %w", ref.Name, err)
		}
		if err := m.Validate(FeedV2, now, sdkbundle.Limits{}); err != nil {
			return err
		}
		if m.Sequence != ptr.Sequence {
			return fmt.Errorf("v2 %s: sequence %d, pointer %d", ref.Name, m.Sequence, ptr.Sequence)
		}
		for _, c := range m.Chunks() {
			if err := checkFile(filepath.Join(dir, sdkbundle.ChunkFile(c.Ref.SHA256)), File{Name: c.Ref.SHA256, SHA256: c.Ref.SHA256, Size: c.Ref.Size}); err != nil {
				return fmt.Errorf("v2 chunk: %w", err)
			}
		}
	}
	return nil
}
