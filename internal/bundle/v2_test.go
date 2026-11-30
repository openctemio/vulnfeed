package bundle

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/contract/transfer"
	sdkbundle "github.com/openctemio/contract/transfer/bundle"

	"github.com/openctemio/vulnfeed/internal/model"
)

var t0 = time.Date(2026, 10, 10, 0, 0, 0, 0, time.UTC)

// big returns a snapshot of n vulnerabilities with one range each; the
// vulnerability with index changed gets a different range end (-1: none).
func big(seq uint64, n, changed int) *Snapshot {
	s := NewSnapshot()
	s.Sequence = seq
	s.Sources = []Source{{Name: "nvd", AsOf: t0}}
	for i := range n {
		id := fmt.Sprintf("CVE-2024-%05d", i)
		end := "2.0"
		if i == changed {
			end = "3.0"
		}
		s.SetVuln(model.Vuln{ID: id, Status: "Analyzed", Description: "d " + id, CWEs: []string{}},
			[]model.Range{{Vuln: id, Product: nginx.Key, Scheme: "generic", Source: "nvd", End: end}},
			map[string]model.Product{nginx.Key: nginx})
	}
	return s
}

// smallChunks makes chunks of about 500 records (cap 1250, the same 2.5x
// ratio as production) for the test, so a few thousand records split.
func smallChunks(t *testing.T) {
	t.Helper()
	oldT, oldM := chunkTarget, chunkMax
	chunkTarget, chunkMax = 500, 1250
	t.Cleanup(func() { chunkTarget, chunkMax = oldT, oldM })
}

// without returns big(seq, n, -1) without the vulnerabilities at the
// given indexes, plus extra new ones (ids after the last index).
func without(seq uint64, n int, drop []int, extra int) *Snapshot {
	skip := map[int]bool{}
	for _, d := range drop {
		skip[d] = true
	}
	s := NewSnapshot()
	s.Sequence = seq
	s.Sources = []Source{{Name: "nvd", AsOf: t0}}
	for i := range n + extra {
		if skip[i] {
			continue
		}
		id := fmt.Sprintf("CVE-2024-%05d", i)
		s.SetVuln(model.Vuln{ID: id, Status: "Analyzed", Description: "d " + id, CWEs: []string{}},
			[]model.Range{{Vuln: id, Product: nginx.Key, Scheme: "generic", Source: "nvd", End: "2.0"}},
			map[string]model.Product{nginx.Key: nginx})
	}
	return s
}

// changedChunks counts the chunks of b that a holds no chunk with the same
// digest of (what a consumer that applied a must fetch and apply).
func changedChunks(a, b []string) int {
	have := map[string]bool{}
	for _, h := range a {
		have[h] = true
	}
	n := 0
	for _, h := range b {
		if !have[h] {
			n++
		}
	}
	return n
}

func writeAt(t *testing.T, prev, next *Snapshot) string {
	t.Helper()
	dir := t.TempDir()
	if _, _, _, err := Write(dir, prev, next, WriteOptions{Now: t0}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func manifestV2(t *testing.T, dir, name string) sdkbundle.Manifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	var m sdkbundle.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func chunkHashes(m sdkbundle.Manifest, stream string) []string {
	var out []string
	for _, s := range m.Streams {
		if s.Name == stream {
			for _, c := range s.Chunks {
				out = append(out, c.SHA256)
			}
		}
	}
	return out
}

func TestV2UnchangedInputGivesIdenticalChunks(t *testing.T) {
	smallChunks(t)
	a := writeAt(t, nil, big(1, 6000, -1))
	b := writeAt(t, nil, big(1, 6000, -1))
	c := writeAt(t, nil, big(2, 6000, -1)) // a later release of the same data
	for _, stream := range []string{"vulns", "ranges", "products"} {
		ha := chunkHashes(manifestV2(t, a, unsignedSnapshotV2), stream)
		hb := chunkHashes(manifestV2(t, b, unsignedSnapshotV2), stream)
		hc := chunkHashes(manifestV2(t, c, unsignedSnapshotV2), stream)
		if stream != "products" && len(ha) < 2 {
			t.Fatalf("%s: %d chunks, did not split", stream, len(ha))
		}
		if strings.Join(ha, ",") != strings.Join(hb, ",") || strings.Join(ha, ",") != strings.Join(hc, ",") {
			t.Fatalf("%s: same input, different chunks", stream)
		}
	}
}

func TestV2OneChangedVulnChangesOneVulnChunkAndOneRangeChunk(t *testing.T) {
	smallChunks(t)
	a := writeAt(t, nil, big(1, 6000, -1))
	b := writeAt(t, nil, big(2, 6000, 3100))
	ma, mb := manifestV2(t, a, unsignedSnapshotV2), manifestV2(t, b, unsignedSnapshotV2)
	if h := chunkHashes(ma, "vulns"); strings.Join(h, ",") != strings.Join(chunkHashes(mb, "vulns"), ",") {
		t.Fatal("vuln records did not change, their chunks must not")
	}
	ha, hb := chunkHashes(ma, "ranges"), chunkHashes(mb, "ranges")
	if len(ha) != len(hb) {
		t.Fatalf("chunk count moved: %d -> %d", len(ha), len(hb))
	}
	diff := 0
	for i := range ha {
		if ha[i] != hb[i] {
			diff++
		}
	}
	// The changed range gets a new id, so it may move to a neighbouring
	// chunk: at most the chunk it left and the chunk it joined change.
	if diff < 1 || diff > 2 {
		t.Fatalf("%d range chunks changed, want 1 (2 if the range id crossed a boundary)", diff)
	}
}

func TestV1OutputUnchangedByV2(t *testing.T) {
	k := newKeys(t)
	dir := build(t, k, snapshot(1, "2.0"), snapshot(2, "3.0"))
	for _, n := range []string{"latest.dsse.json", "snapshot.manifest.dsse.json", "delta.manifest.dsse.json", "keyset.dsse.json",
		"snapshot-products.jsonl.gz", "snapshot-vulns.jsonl.gz", "snapshot-ranges.jsonl.gz", "delta-vulns.jsonl.gz"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Fatalf("v1 file %s missing: %v", n, err)
		}
	}
	if _, err := VerifyDir(dir, VerifyOptions{PinnedRoot: k.rootID, AppliedSeq: 1, Now: time.Now()}); err != nil {
		t.Fatalf("v1 verify: %v", err)
	}
	for _, n := range []string{unsignedSnapshotV2, unsignedDeltaV2, "snapshot.manifest.json", "latest.json"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			t.Fatalf("unsigned %s left in a signed release", n)
		}
	}
}

type collect struct {
	vulns, ranges, products map[string]bool
	completes               int
}

func (c *collect) ApplyChunk(_ context.Context, ch *sdkbundle.Chunk, _ sdkbundle.State) error {
	return ch.Records(func(line []byte) error {
		var r struct {
			ID      string `json:"id"`
			Key     string `json:"key"`
			Vuln    string `json:"vuln"`
			Product string `json:"product"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return err
		}
		switch {
		case r.Key != "":
			c.products[r.Key] = true
		case r.ID != "":
			c.vulns[r.ID] = true
		default:
			c.ranges[r.Vuln] = true
		}
		return nil
	})
}

func (c *collect) Complete(context.Context, *sdkbundle.Manifest, sdkbundle.State) error {
	c.completes++
	return nil
}

func TestV2RoundTripWithSDKConsumer(t *testing.T) {
	k := newKeys(t)
	dir := t.TempDir()
	if _, _, _, err := Write(dir, big(1, 3000, -1), big(2, 3000, 5), WriteOptions{Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := Sign(dir, k.priv, k.keyset, k.rootID, time.Now()); err != nil {
		t.Fatal(err)
	}
	v, err := VerifyDir(dir, VerifyOptions{PinnedRoot: k.rootID, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyV2(dir, v.KeySet, time.Now()); err != nil {
		t.Fatalf("VerifyV2: %v", err)
	}
	srv := httptest.NewServer(http.FileServer(http.Dir(dir)))
	defer srv.Close()
	f, err := transfer.New(transfer.Config{Origins: []transfer.Origin{{URL: srv.URL}}, CacheDir: t.TempDir(), Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	col := &collect{vulns: map[string]bool{}, ranges: map[string]bool{}, products: map[string]bool{}}
	pub, _ := k.priv.Public().(ed25519.PublicKey)
	c, err := sdkbundle.NewConsumer(sdkbundle.Config{Feed: FeedV2, Fetcher: f, Verifier: sdkbundle.NewEd25519Verifier(pub),
		Checkpoint: sdkbundle.FileCheckpoint{Path: filepath.Join(t.TempDir(), "cp.json")}, Applier: col})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != sdkbundle.KindSnapshot || len(col.vulns) != 3000 || len(col.ranges) != 3000 || !col.products[nginx.Key] || col.completes != 1 {
		t.Fatalf("res %+v vulns %d ranges %d products %v", res, len(col.vulns), len(col.ranges), col.products)
	}
}

// A GitHub release holds 1000 assets and a chunk is one asset: chunks must
// be large (up to ChunkRecords records), not the SDK's 2000-record default.
func TestV2ChunksAreLargeEnoughForTheAssetCap(t *testing.T) {
	const n = 45000
	dir := writeAt(t, nil, big(1, n, -1))
	m := manifestV2(t, dir, unsignedSnapshotV2)
	for _, s := range m.Streams {
		// Content-defined chunks hold at least a quarter of the target.
		want := n/(ChunkTargetRecords/4) + 1
		if s.Name == "products" {
			want = 1
		}
		if len(s.Chunks) > want+1 {
			t.Errorf("stream %s: %d chunks for %d records, want at most %d", s.Name, len(s.Chunks), n, want+1)
		}
		for _, c := range s.Chunks {
			if c.Records > ChunkRecords {
				t.Errorf("stream %s: chunk of %d records, importer cap is %d", s.Name, c.Records, ChunkRecords)
			}
		}
	}
	if err := CheckAssetCount(dir); err != nil {
		t.Error(err)
	}
}

// Inserting or removing records changes only the chunks that held them:
// the chunks of every unchanged record keep their digests, so a platform
// that applied the previous snapshot applies only these few chunks.
func TestV2InsertAndRemoveChangeOnlyNeighbouringChunks(t *testing.T) {
	smallChunks(t)
	const n = 20000
	full := without(1, n, nil, 0)
	cases := []struct {
		name       string
		prev, next *Snapshot
		edits      int
	}{
		{"one inserted at the start", without(1, n, []int{0}, 0), full, 1},
		{"one inserted in the middle", without(1, n, []int{10007}, 0), full, 1},
		{"one removed in the middle", full, without(2, n, []int{10007}, 0), 1},
		{"three removed apart", full, without(2, n, []int{1500, 9000, 17000}, 0), 3},
		{"new ids appended", full, without(2, n, nil, 40), 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mb := manifestV2(t, writeAt(t, nil, tc.prev), unsignedSnapshotV2)
			m := manifestV2(t, writeAt(t, nil, tc.next), unsignedSnapshotV2)
			for _, stream := range []string{"vulns", "ranges"} {
				a, b := chunkHashes(mb, stream), chunkHashes(m, stream)
				if len(a) < 10 {
					t.Fatalf("%s: %d chunks, did not split", stream, len(a))
				}
				// Each edit changes the chunk that held the record, and at
				// most the next one when it moved a boundary or a cap cut.
				if got := changedChunks(a, b); got > 2*tc.edits {
					t.Errorf("%s: %d of %d chunks changed for %d edits, want at most %d", stream, got, len(b), tc.edits, 2*tc.edits)
				}
			}
		})
	}
}

func TestCheckAssetCountRefusesTooManyFiles(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i <= MaxAssets; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%04d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := CheckAssetCount(dir); err == nil {
		t.Fatal("want an error above MaxAssets")
	}
}
