package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openctemio/vulnfeed/internal/alias"
	"github.com/openctemio/vulnfeed/internal/cve5"
)

func decodeFixture(t *testing.T, dir, name string) cve5.Record {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", dir, name))
	if err != nil {
		t.Fatal(err)
	}
	r, ok, err := cve5.Decode(bytes.NewReader(b))
	if err != nil || !ok {
		t.Fatalf("%s: %v %v", name, ok, err)
	}
	return r
}

// aliasRun builds a snapshot from CVE List fixtures alone and applies the
// dictionary.
func aliasRun(t *testing.T, names ...string) (map[string]string, []alias.Entry, alias.Stats) {
	t.Helper()
	now := time.Date(2026, 12, 20, 2, 0, 0, 0, time.UTC)
	var list []cve5.Record
	for _, n := range names {
		list = append(list, decodeFixture(t, "alias-single-source", n))
	}
	state := map[string]alias.Obs{}
	s, err := Build(context.Background(), nil, &fakePager{}, Options{Now: now, CVEList: &fakeList{baseline: list, asOf: now}, AliasState: state})
	if err != nil {
		t.Fatal(err)
	}
	entries, st, err := Aliases(s, state)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	products := map[string]string{}
	for id, rs := range s.Ranges {
		products[id] = rs[0].Product
	}
	return products, entries, st
}

// Golden: one CNA publishes three records that pair the name "Acme Widget"
// with the CPE of an unrelated popular product. Another CNA's record for
// the real Acme Widget keeps its own product: nothing is remapped, no entry
// is published, and the mapping is held with its single source.
func TestGoldenSingleCNAAliasIsHeld(t *testing.T) {
	products, entries, st := aliasRun(t, "single-cna-1.json", "single-cna-2.json", "single-cna-3.json", "victim.json")
	if got := products["CVE-2026-90010"]; got != "cpe:a:acme:widget" {
		t.Fatalf("the other CNA's record was repointed to %s", got)
	}
	for _, e := range entries {
		if e.Value == "a:acme:widget" {
			t.Errorf("entry published: %+v", e)
		}
	}
	got, err := json.MarshalIndent(st.TopHeld, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	golden := filepath.Join("testdata", "alias-single-source.golden.json")
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("held differs:\n%s\nwant:\n%s", got, want)
	}
}

// A second, independent CNA stating the same pairing corroborates it: the
// mapping is learned and applied (the rule needs two authorities, not one).
func TestSecondCNACorroboratesAlias(t *testing.T) {
	products, entries, st := aliasRun(t, "single-cna-1.json", "single-cna-2.json", "second-cna.json", "victim.json")
	if got := products["CVE-2026-90010"]; got != "cpe:a:apache:http_server" {
		t.Errorf("corroborated mapping not applied: %s", got)
	}
	found := false
	for _, e := range entries {
		if e.Value == "a:acme:widget" && e.Target == "a:apache:http_server" && e.Basis == alias.BasisLearned {
			found = true
		}
	}
	if !found || st.Held != 0 {
		t.Errorf("entries %+v held %+v", entries, st.TopHeld)
	}
}
