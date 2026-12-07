package collect

import (
	"context"
	"time"

	"bytes"
	"encoding/json"
	"flag"
	"github.com/openctemio/vulnfeed/internal/bundle"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/openctemio/vulnfeed/internal/cve5"
	"github.com/openctemio/vulnfeed/internal/intel"
)

var update = flag.Bool("update", false, "rewrite golden files")

func loadSSVC(t *testing.T, name string) cve5.Record {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "ssvc", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	rec, ok, err := cve5.Decode(bytes.NewReader(b))
	if err != nil || !ok {
		t.Fatalf("%s: ok %v err %v", name, ok, err)
	}
	return rec
}

// The golden file is the stream's entries file for the fixture records, as
// published: the positive fixtures appear, the negative ones (names start
// "negative-") never do.
func TestSSVCGolden(t *testing.T) {
	files, err := filepath.Glob("testdata/ssvc/*.json")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	state := map[string]intel.SSVCEntry{}
	for _, f := range files {
		observeSSVC(state, loadSSVC(t, strings.TrimSuffix(filepath.Base(f), ".json")))
	}
	var ids []string
	for id := range state {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, id := range ids {
		if err := enc.Encode(state[id]); err != nil {
			t.Fatal(err)
		}
	}
	golden := filepath.Join("testdata", "ssvc.golden.jsonl")
	if *update {
		if err := os.WriteFile(golden, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, buf.Bytes()) {
		t.Fatalf("golden differs:\n%s\nwant:\n%s", buf.Bytes(), want)
	}
	for _, id := range ids {
		if id >= "CVE-2024-20000" {
			t.Errorf("negative fixture %s was carried", id)
		}
	}
}

func TestObserveSSVCValues(t *testing.T) {
	st := map[string]intel.SSVCEntry{}
	observeSSVC(st, loadSSVC(t, "poc"))
	e := st["CVE-2024-10002"]
	if e.Exploitation != "poc" || e.Automatable != "yes" || e.TechnicalImpact != "partial" || e.Updated != "2024-05-04T08:30:00Z" {
		t.Fatalf("%+v", e)
	}
	observeSSVC(st, loadSSVC(t, "unknown-automatable"))
	if e := st["CVE-2024-10004"]; e.Exploitation != "active" || e.Automatable != "" || e.TechnicalImpact != "" {
		t.Fatalf("unknown automatable/impact dropped, exploitation kept: %+v", e)
	}
}

func TestObserveSSVCReplacesAndRemoves(t *testing.T) {
	st := map[string]intel.SSVCEntry{}
	observeSSVC(st, loadSSVC(t, "active"))
	if st["CVE-2024-10001"].Exploitation != "active" {
		t.Fatal(st)
	}
	// The same CVE re-read with CISA's value gone, unusable, or the record
	// rejected: the stale entry must leave the state.
	for _, mutate := range []func(*cve5.Record){
		func(r *cve5.Record) { r.ADP = nil },
		func(r *cve5.Record) { r.ADP[0].SSVC.Exploitation = "maybe" },
		func(r *cve5.Record) { r.Rejected = true },
	} {
		st := map[string]intel.SSVCEntry{"CVE-2024-10001": {CVE: "CVE-2024-10001", Exploitation: "active", Updated: "2024-05-02T10:00:00Z"}}
		r := loadSSVC(t, "active")
		mutate(&r)
		observeSSVC(st, r)
		if len(st) != 0 {
			t.Errorf("stale entry kept: %v", st)
		}
	}
	// Re-read with a newer value replaces it.
	st = map[string]intel.SSVCEntry{"CVE-2024-10001": {CVE: "CVE-2024-10001", Exploitation: "none", Updated: "2024-01-01T00:00:00Z"}}
	observeSSVC(st, loadSSVC(t, "active"))
	if st["CVE-2024-10001"].Exploitation != "active" {
		t.Fatal(st)
	}
}

type ssvcList struct {
	recs                        []cve5.Record
	changedCalls, baselineCalls int
}

func (f *ssvcList) Changed(_ context.Context, _, _ time.Time, fn func(cve5.Record)) error {
	f.changedCalls++
	return nil
}

func (f *ssvcList) Baseline(_ context.Context, fn func(cve5.Record)) (time.Time, error) {
	f.baselineCalls++
	for _, r := range f.recs {
		fn(r)
	}
	return time.Now(), nil
}

// With no previous SSVC stream the delta read would leave the state nearly
// empty: ForceBaseline reads the baseline even though a cursor exists.
func TestReadCVEListForcesBaseline(t *testing.T) {
	since := time.Now().Add(-time.Hour)
	for _, force := range []bool{false, true} {
		src := &ssvcList{recs: []cve5.Record{loadSSVC(t, "active"), loadSSVC(t, "negative-other-adp")}}
		st := map[string]intel.SSVCEntry{}
		if err := readCVEList(context.Background(), bundle.NewSnapshot(), src, since, time.Now(), nil, st, force, nil); err != nil {
			t.Fatal(err)
		}
		if force != (src.baselineCalls == 1) {
			t.Errorf("force %v: baseline read %d times", force, src.baselineCalls)
		}
		if force && (len(st) != 1 || st["CVE-2024-10001"].Exploitation != "active") {
			t.Errorf("state %v", st)
		}
	}
}
