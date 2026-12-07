package bundle

import (
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/vulnfeed/internal/card"
	"github.com/openctemio/vulnfeed/internal/intel"
)

func testKEV(n int, asOf time.Time) *intel.KEV {
	k := &intel.KEV{AsOf: asOf, Version: "2026.10.24"}
	for i := 0; i < n; i++ {
		k.Entries = append(k.Entries, intel.KEVEntry{CVE: fmt.Sprintf("CVE-2021-%05d", 10000+i), Vendor: "V", Product: "P",
			Name: "N", Description: "D", DateAdded: "2022-03-03", Ransomware: "Unknown", CWEs: []string{"CWE-79"}})
	}
	return k
}

func testEPSS(n int, asOf time.Time) *intel.EPSS {
	e := &intel.EPSS{AsOf: asOf, Version: "v2025.03.14"}
	for i := 0; i < n; i++ {
		e.Entries = append(e.Entries, intel.EPSSEntry{CVE: fmt.Sprintf("CVE-2020-%05d", i), Score: 0.25, Percentile: 0.5})
	}
	return e
}

func buildWithIntel(t *testing.T, k keys, seq uint64, in IntelInput, prevDir string, prev *IntelManifest) (string, *IntelManifest, []string) {
	t.Helper()
	dir := t.TempDir()
	if _, _, _, err := Write(dir, nil, snapshot(seq, "1.20.1"), WriteOptions{Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	m, notes, err := WriteIntel(dir, seq, time.Now(), in, prevDir, prev)
	if err != nil {
		t.Fatal(err)
	}
	if err := Sign(dir, k.priv, k.keyset, k.rootID, time.Now()); err != nil {
		t.Fatal(err)
	}
	return dir, m, notes
}

var (
	day1 = time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	day2 = day1.Add(24 * time.Hour)
)

func TestIntelRoundTrip(t *testing.T) {
	k := newKeys(t)
	dir, m, _ := buildWithIntel(t, k, 7, IntelInput{KEV: testKEV(600, day1), EPSS: testEPSS(1000, day1)}, "", nil)
	got, err := VerifyIntel(dir, verifiedKeySet(t, k), 7)
	if err != nil || got == nil {
		t.Fatal(got, err)
	}
	if f := got.Stream("kev").FetchedAt; f.IsZero() || f.After(time.Now().Add(time.Minute)) {
		t.Fatalf("fetched_at %v", f)
	}
	if len(got.Streams) != 2 || got.Streams[0].Name != "epss" || got.Streams[1].Name != "kev" || got.Sequence != 7 {
		t.Fatalf("%+v", got)
	}
	kev := got.Stream("kev")
	if kev.File.Records != 600 || !kev.AsOf.Equal(day1) || kev.Attribution == "" || m.Stream("kev").File.SHA256 != kev.File.SHA256 {
		t.Fatalf("%+v", kev)
	}
	ents, err := ReadKEV(dir, kev)
	if err != nil || len(ents) != 600 || ents[0].CVE != "CVE-2021-10000" {
		t.Fatal(len(ents), err)
	}
	sc, err := ReadEPSS(dir, got.Stream("epss"))
	if err != nil || len(sc) != 1000 || sc[1].Score != 0.25 {
		t.Fatal(len(sc), err)
	}
}

func TestIntelVerifyRefusals(t *testing.T) {
	k := newKeys(t)
	dir, _, _ := buildWithIntel(t, k, 7, IntelInput{KEV: testKEV(600, day1)}, "", nil)
	ks := verifiedKeySet(t, k)
	if _, err := VerifyIntel(dir, ks, 8); err == nil || !strings.Contains(err.Error(), "sequence") {
		t.Errorf("another release's sequence must be refused: %v", err)
	}
	// A tampered entries file fails its hash.
	f := filepath.Join(dir, IntelFileName("kev"))
	b, _ := os.ReadFile(f)
	b[len(b)/2] ^= 0xff
	if err := os.WriteFile(f, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyIntel(dir, ks, 7); err == nil {
		t.Error("a tampered file must fail")
	}
	// Another key set does not verify the signature.
	other := newKeys(t)
	if _, err := VerifyIntel(dir, verifiedKeySet(t, other), 7); err == nil {
		t.Error("a signature of another key set must fail")
	}
	// A directory without the manifest is fine (old releases).
	if m, err := VerifyIntel(t.TempDir(), ks, 7); m != nil || err != nil {
		t.Errorf("no manifest: %v %v", m, err)
	}
}

func TestIntelCarriesForwardWhenFetchFailed(t *testing.T) {
	k := newKeys(t)
	d1, m1, _ := buildWithIntel(t, k, 7, IntelInput{KEV: testKEV(600, day1), EPSS: testEPSS(1000, day1)}, "", nil)
	// The next build could not read EPSS at all and read a newer KEV.
	d2, m2, notes := buildWithIntel(t, k, 8, IntelInput{KEV: testKEV(601, day2)}, d1, m1)
	got, err := VerifyIntel(d2, verifiedKeySet(t, k), 8)
	if err != nil {
		t.Fatal(err, notes)
	}
	if !got.Stream("kev").AsOf.Equal(day2) || got.Stream("kev").File.Records != 601 {
		t.Errorf("fresh KEV published: %+v", got.Stream("kev"))
	}
	e := got.Stream("epss")
	if e == nil || !e.AsOf.Equal(day1) || e.File.SHA256 != m1.Stream("epss").File.SHA256 || m2.Stream("epss") == nil {
		t.Fatalf("EPSS carried with its older data date: %+v", e)
	}
	if !e.FetchedAt.Equal(m1.Stream("epss").FetchedAt) || !got.Stream("kev").FetchedAt.After(e.FetchedAt.Add(-time.Second)) {
		t.Errorf("a carried stream keeps its fetch time: %v vs %v", e.FetchedAt, m1.Stream("epss").FetchedAt)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "epss: carried forward") {
		t.Errorf("notes %v", notes)
	}
}

func TestIntelNeverRollsBackOrShrinks(t *testing.T) {
	k := newKeys(t)
	d1, m1, _ := buildWithIntel(t, k, 7, IntelInput{KEV: testKEV(600, day2), EPSS: testEPSS(1000, day2)}, "", nil)
	// An older KEV copy and a truncated EPSS copy are both refused.
	d2, _, notes := buildWithIntel(t, k, 8, IntelInput{KEV: testKEV(600, day1), EPSS: testEPSS(500, day2.Add(time.Hour))}, d1, m1)
	got, err := VerifyIntel(d2, verifiedKeySet(t, k), 8)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Stream("kev").AsOf.Equal(day2) {
		t.Errorf("an older data date must not replace the newer: %+v", got.Stream("kev"))
	}
	if got.Stream("epss").File.Records != 1000 || !got.Stream("epss").AsOf.Equal(day2) {
		t.Errorf("a truncated snapshot must not replace the previous: %+v", got.Stream("epss"))
	}
	j := strings.Join(notes, "\n")
	if !strings.Contains(j, "older than") || !strings.Contains(j, "truncated") {
		t.Errorf("notes %v", notes)
	}
}

func TestIntelNothingToPublish(t *testing.T) {
	dir := t.TempDir()
	m, _, err := WriteIntel(dir, 1, time.Now(), IntelInput{}, "", nil)
	if m != nil || err != nil {
		t.Fatal(m, err)
	}
	if _, err := os.Stat(filepath.Join(dir, unsignedIntelManifest)); err == nil {
		t.Error("no manifest may be written without streams")
	}
}

func testCards(t *testing.T) []*card.Card {
	t.Helper()
	cs, err := card.LoadDir("../../cards", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		at := c.UpdatedAt
		c.Review.State, c.Review.Mode, c.Review.ReviewedBy, c.Review.ReviewedAt = card.StateReviewed, card.ModeTwoPerson, "reviewer", &at
	}
	return cs
}

func TestIntelCardsRoundTrip(t *testing.T) {
	k := newKeys(t)
	cs := testCards(t)
	dir, _, _ := buildWithIntel(t, k, 9, IntelInput{KEV: testKEV(600, day1), Cards: cs}, "", nil)
	got, err := VerifyIntel(dir, verifiedKeySet(t, k), 9)
	if err != nil {
		t.Fatal(err)
	}
	s := got.Stream(card.StreamName)
	if s == nil || s.Version != card.Schema || s.File.Records != len(cs) || !s.AsOf.Equal(CardsAsOf(cs)) || s.Attribution != card.Attribution {
		t.Fatalf("%+v", s)
	}
	back, err := ReadCards(dir, s, time.Now())
	if err != nil || len(back) != len(cs) || back[0].ID != cs[0].ID || len(back[0].Affected) != len(cs[0].Affected) {
		t.Fatal(len(back), err)
	}

	// A build without cards carries the previous release's stream forward.
	dir2, m2, notes := buildWithIntel(t, k, 10, IntelInput{KEV: testKEV(600, day2)}, dir, got)
	if m2.Stream(card.StreamName) == nil || !strings.Contains(strings.Join(notes, ";"), "cards: carried forward") {
		t.Fatal(notes)
	}
	if _, err := VerifyIntel(dir2, verifiedKeySet(t, k), 10); err != nil {
		t.Fatal(err)
	}
}

func TestReadCardsRefusesUnpublished(t *testing.T) {
	k := newKeys(t)
	cs := testCards(t)
	cs[0].Review = card.Review{State: card.StateInReview, Author: cs[0].Review.Author}
	dir, _, _ := buildWithIntel(t, k, 9, IntelInput{Cards: cs}, "", nil)
	got, err := VerifyIntel(dir, verifiedKeySet(t, k), 9)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCards(dir, got.Stream(card.StreamName), time.Now()); err == nil {
		t.Fatal("a card in review was read as published")
	}
}

// A card mis-dated by a reviewer (a wrong year) must never stop KEV and
// EPSS: the platform refuses the whole manifest when one stream is dated
// more than FutureSkew ahead.
func TestIntelMisdatedCardKeepsKEV(t *testing.T) {
	k := newKeys(t)
	cs := testCards(t)
	far := time.Date(2062, 11, 18, 10, 0, 0, 0, time.UTC)
	cs[0].Review.ReviewedAt = &far // past Validate, as an older builder allowed
	start := time.Now()
	dir, _, _ := buildWithIntel(t, k, 9, IntelInput{KEV: testKEV(600, day1), Cards: cs}, "", nil)
	got, err := VerifyIntel(dir, verifiedKeySet(t, k), 9)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.CheckDates(time.Now()); err != nil {
		t.Fatalf("the platform would refuse the manifest: %v", err)
	}
	if s := got.Stream(card.StreamName); s == nil || s.AsOf.After(time.Now()) || s.AsOf.Before(start.Add(-time.Second)) {
		t.Fatalf("cards data date not capped at the build time: %+v", s)
	}
	if s := got.Stream(intel.StreamKEV); s == nil || s.File.Records != 600 {
		t.Fatal("KEV not published")
	}
}

// A previous release whose cards stream is dated in the future (built
// before the cap) is never carried forward nor used as the date baseline:
// the next release publishes KEV and a fresh cards stream, and passes the
// platform's rule.
func TestIntelFutureStreamNeverCarried(t *testing.T) {
	k := newKeys(t)
	cs := testCards(t)
	dir, _, _ := buildWithIntel(t, k, 9, IntelInput{KEV: testKEV(600, day1), Cards: cs}, "", nil)
	prev, err := VerifyIntel(dir, verifiedKeySet(t, k), 9)
	if err != nil {
		t.Fatal(err)
	}
	prev.Stream(card.StreamName).AsOf = time.Date(2062, 11, 18, 10, 0, 0, 0, time.UTC)

	// Without cards: the future stream is dropped, KEV still ships.
	_, m, notes := buildWithIntel(t, k, 10, IntelInput{KEV: testKEV(600, day2)}, dir, prev)
	if m.Stream(card.StreamName) != nil || !strings.Contains(strings.Join(notes, ";"), "in the future; not carried forward") {
		t.Fatal(notes)
	}
	if m.Stream(intel.StreamKEV) == nil || m.CheckDates(time.Now()) != nil {
		t.Fatal("KEV missing or the manifest would be refused")
	}

	// With corrected cards (an older date): published, not refused as
	// older than the future baseline.
	_, m, notes = buildWithIntel(t, k, 10, IntelInput{KEV: testKEV(600, day2), Cards: cs}, dir, prev)
	if s := m.Stream(card.StreamName); s == nil || !s.AsOf.Equal(CardsAsOf(cs)) {
		t.Fatal(notes)
	}
	if err := m.CheckDates(time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestIntelCheckDates(t *testing.T) {
	now := time.Now()
	m := &IntelManifest{Streams: []IntelStream{{Name: intel.StreamKEV, AsOf: now.Add(FutureSkew - time.Minute)}}}
	if err := m.CheckDates(now); err != nil {
		t.Fatal(err)
	}
	m.Streams = append(m.Streams, IntelStream{Name: card.StreamName, AsOf: now.Add(FutureSkew + time.Minute)})
	if err := m.CheckDates(now); err == nil {
		t.Fatal("a stream past the platform's limit accepted")
	}
}

func testSSVC(n int, asOf time.Time) *intel.SSVC {
	s := &intel.SSVC{AsOf: asOf, Version: intel.SSVCVersion}
	for i := 0; i < n; i++ {
		s.Entries = append(s.Entries, intel.SSVCEntry{CVE: fmt.Sprintf("CVE-2025-%05d", 10000+i), Exploitation: "poc",
			Automatable: "yes", TechnicalImpact: "total", Updated: asOf.Format(time.RFC3339)})
	}
	return s
}

func TestIntelSSVCRoundTrip(t *testing.T) {
	k := newKeys(t)
	dir, _, _ := buildWithIntel(t, k, 7, IntelInput{KEV: testKEV(600, day1), SSVC: testSSVC(50, day1)}, "", nil)
	got, err := VerifyIntel(dir, verifiedKeySet(t, k), 7)
	if err != nil {
		t.Fatal(err)
	}
	s := got.Stream("ssvc")
	if s == nil || s.File.Records != 50 || !s.AsOf.Equal(day1) || s.Version != intel.SSVCVersion || !strings.Contains(s.Attribution, "CISA Vulnrichment") {
		t.Fatalf("%+v", s)
	}
	ents, err := ReadSSVC(dir, s)
	if err != nil || len(ents) != 50 || ents[0].CVE != "CVE-2025-10000" || ents[0].Exploitation != "poc" {
		t.Fatal(len(ents), err)
	}
}

func TestIntelSSVCShrinkGuardAndCarry(t *testing.T) {
	k := newKeys(t)
	d1, m1, _ := buildWithIntel(t, k, 7, IntelInput{SSVC: testSSVC(100, day1)}, "", nil)
	// 80 of 100 records is under the 90 % floor: refused, the previous copy
	// is carried with its older data date.
	d2, m2, notes := buildWithIntel(t, k, 8, IntelInput{SSVC: testSSVC(80, day2)}, d1, m1)
	got, err := VerifyIntel(d2, verifiedKeySet(t, k), 8)
	if err != nil {
		t.Fatal(err)
	}
	if s := got.Stream("ssvc"); s.File.Records != 100 || !s.AsOf.Equal(day1) || s.File.SHA256 != m1.Stream("ssvc").File.SHA256 {
		t.Errorf("shrunk copy replaced the previous: %+v", s)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "truncated") {
		t.Errorf("notes %v", notes)
	}
	// A build that did not produce SSVC at all (no CVE List read) carries it.
	d3, _, _ := buildWithIntel(t, k, 9, IntelInput{KEV: testKEV(600, day2)}, d2, m2)
	got, err = VerifyIntel(d3, verifiedKeySet(t, k), 9)
	if err != nil || got.Stream("ssvc") == nil || got.Stream("ssvc").File.Records != 100 {
		t.Fatal(got, err)
	}
	// A within-guard newer copy is published.
	d4, _, _ := buildWithIntel(t, k, 10, IntelInput{SSVC: testSSVC(95, day2)}, d3, got)
	got, err = VerifyIntel(d4, verifiedKeySet(t, k), 10)
	if err != nil || got.Stream("ssvc").File.Records != 95 || !got.Stream("ssvc").AsOf.Equal(day2) {
		t.Fatal(got, err)
	}
}

func TestReadSSVCRefusals(t *testing.T) {
	line := func(id, ex string) string {
		return fmt.Sprintf(`{"cve":%q,"exploitation":%q,"updated":"2025-03-01T10:00:00Z"}`, id, ex)
	}
	cases := map[string][]string{
		"unknown value": {line("CVE-2025-00001", "weaponised")},
		"bad id":        {line("GHSA-1", "poc")},
		"unsorted":      {line("CVE-2025-00002", "poc"), line("CVE-2025-00001", "poc")},
		"duplicate":     {line("CVE-2025-00001", "poc"), line("CVE-2025-00001", "poc")},
		"extra field":   {`{"cve":"CVE-2025-00001","exploitation":"poc","updated":"2025-03-01T10:00:00Z","body":"x"}`},
	}
	for name, lines := range cases {
		dir := t.TempDir()
		raw := strings.Join(lines, "\n") + "\n"
		if err := writeRawGz(filepath.Join(dir, IntelFileName("ssvc")), raw); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadSSVC(dir, &IntelStream{Name: "ssvc", File: File{Name: IntelFileName("ssvc"), Records: len(lines)}}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func writeRawGz(path, s string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(f)
	if _, err := zw.Write([]byte(s)); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return f.Close()
}
