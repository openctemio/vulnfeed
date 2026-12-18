package cve5

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// deltaRepo serves the release listing and the delta archives on top of the
// fake commits repository.
type deltaRepo struct {
	*fakeRepo
	releases  []map[string]any
	downloads map[string][]byte
}

func deltaZip(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, b := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(b)
	}
	_ = zw.Close()
	return buf.Bytes()
}

// addDelta adds a release holding one delta archive named name.
func (d *deltaRepo) addDelta(name string, zipBytes []byte, digestOK bool) {
	sum := sha256.Sum256(zipBytes)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if !digestOK {
		digest = "sha256:" + strings.Repeat("0", 64)
	}
	d.downloads["/dl/"+name] = zipBytes
	d.releases = append(d.releases, map[string]any{"assets": []map[string]any{
		{"name": "2026-10-18_all_CVEs_at_midnight.zip.zip", "size": 10, "digest": "sha256:00", "browser_download_url": "https://x/dl/base"},
		{"name": name, "size": len(zipBytes), "digest": digest, "browser_download_url": "https://HOST/dl/" + name},
	}})
}

func (d *deltaRepo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/api/repos/CVEProject/cvelistV5/releases":
		if r.URL.Query().Get("page") != "1" {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		b, _ := json.Marshal(d.releases)
		_, _ = w.Write(bytes.ReplaceAll(b, []byte("https://HOST"), []byte("https://"+r.Host)))
	case strings.HasPrefix(r.URL.Path, "/dl/") && d.downloads[r.URL.Path] != nil:
		d.fakeRepo.hits[r.URL.Path]++
		_, _ = w.Write(d.downloads[r.URL.Path])
	default:
		d.fakeRepo.ServeHTTP(w, r)
	}
}

func newDeltaRepo(t *testing.T) *deltaRepo {
	return &deltaRepo{fakeRepo: newFakeRepo(t), downloads: map[string][]byte{}}
}

func publishedRecord(t *testing.T) []byte {
	b, err := os.ReadFile("testdata/published.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func at(day, hh int) time.Time { return time.Date(2026, 10, day, hh, 0, 0, 0, time.UTC) }

func TestChangedReadsDeltasAndOnlyTheTailFromCommits(t *testing.T) {
	d := newDeltaRepo(t)
	pub := publishedRecord(t)
	d.addDelta("2026-10-18_delta_CVEs_at_0100Z.zip", deltaZip(t, map[string][]byte{"deltaCves/CVE-2026-10001.json": pub}), true)
	d.addDelta("2026-10-18_delta_CVEs_at_0700Z.zip", deltaZip(t, map[string][]byte{"deltaCves/CVE-2026-10001.json": pub}), true)
	d.addDelta("2026-10-18_delta_CVEs_at_0800Z.zip", deltaZip(t, map[string][]byte{"deltaCves/CVE-2026-10001.json": pub}), true)
	c := testClient(t, d)
	var descs []string
	err := c.Changed(context.Background(), at(18, 2), at(18, 10), func(r Record) { descs = append(descs, r.Vuln.Description) })
	if err != nil {
		t.Fatal(err)
	}
	// The newest archive of the day only; the older ones are subsets.
	if d.hits["/dl/2026-10-18_delta_CVEs_at_0800Z.zip"] != 1 || d.hits["/dl/2026-10-18_delta_CVEs_at_0700Z.zip"] != 0 || d.hits["/dl/2026-10-18_delta_CVEs_at_0100Z.zip"] != 0 {
		t.Fatalf("downloads %v", d.hits)
	}
	// The archive's record first, then the commits' newer version of the tail.
	if len(descs) != 2 || strings.HasSuffix(descs[0], "(updated).") || !strings.HasSuffix(descs[1], "(updated).") {
		t.Fatalf("records %v", descs)
	}
	if d.hits["/api/repos/CVEProject/cvelistV5/commits"] != 1 {
		t.Fatalf("commit lists %d", d.hits["/api/repos/CVEProject/cvelistV5/commits"])
	}
}

func TestChangedFullyCoveredByDeltasNeverTouchesCommits(t *testing.T) {
	d := newDeltaRepo(t)
	pub := publishedRecord(t)
	d.addDelta("2026-10-17_delta_CVEs_at_end_of_day.zip", deltaZip(t, map[string][]byte{"deltaCves/CVE-2026-10001.json": pub}), true)
	d.addDelta("2026-10-18_delta_CVEs_at_0600Z.zip", deltaZip(t, map[string][]byte{"deltaCves/CVE-2026-10001.json": pub}), true)
	// A backlog the commits API would refuse is read from the archives.
	c := testClient(t, &pagedDelta{d})
	n := 0
	if err := c.Changed(context.Background(), at(17, 5), at(18, 6), func(Record) { n++ }); err != nil {
		t.Fatal(err)
	}
	if n != 2 || d.hits["/api/repos/CVEProject/cvelistV5/commits"] != 0 {
		t.Fatalf("records %d, commit lists %d", n, d.hits["/api/repos/CVEProject/cvelistV5/commits"])
	}
}

// pagedDelta answers every commit list page with 100 commits, as pagedRepo.
type pagedDelta struct{ *deltaRepo }

func (p *pagedDelta) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/repos/CVEProject/cvelistV5/commits" {
		p.fakeRepo.hits[r.URL.Path]++
		(&pagedRepo{p.fakeRepo}).ServeHTTP(w, r)
		return
	}
	p.deltaRepo.ServeHTTP(w, r)
}

func TestChangedMissingDayFallsBackToCommits(t *testing.T) {
	d := newDeltaRepo(t)
	// No archive for the 17th: nothing covers the start, so the commits
	// API reads the whole window (and a backlog is still too many).
	d.addDelta("2026-10-18_delta_CVEs_at_0600Z.zip", deltaZip(t, map[string][]byte{"deltaCves/CVE-2026-10001.json": publishedRecord(t)}), true)
	c := testClient(t, &pagedDelta{d})
	err := c.Changed(context.Background(), at(17, 5), at(18, 6), func(Record) {})
	if !errors.Is(err, ErrTooManyChanges) {
		t.Fatalf("got %v", err)
	}
	if d.hits["/dl/2026-10-18_delta_CVEs_at_0600Z.zip"] != 0 {
		t.Fatal("an archive after a gap was applied")
	}
}

func TestChangedBadDeltaDigestFallsBackToCommits(t *testing.T) {
	d := newDeltaRepo(t)
	d.addDelta("2026-10-18_delta_CVEs_at_0700Z.zip", deltaZip(t, map[string][]byte{"deltaCves/CVE-2026-10001.json": publishedRecord(t)}), false)
	var descs []string
	if err := testClient(t, d).Changed(context.Background(), at(18, 2), at(18, 8), func(r Record) { descs = append(descs, r.Vuln.Description) }); err != nil {
		t.Fatal(err)
	}
	if len(descs) != 1 || !strings.HasSuffix(descs[0], "(updated).") {
		t.Fatalf("an archive with the wrong digest was applied: %v", descs)
	}
}

func TestChangedDeltaThatStopsBeforeTheWindowIsNotUsed(t *testing.T) {
	d := newDeltaRepo(t)
	// 0100Z covers up to 01:00; the window starts at 02:00.
	d.addDelta("2026-10-18_delta_CVEs_at_0100Z.zip", deltaZip(t, map[string][]byte{"deltaCves/CVE-2026-10001.json": publishedRecord(t)}), true)
	if err := testClient(t, d).Changed(context.Background(), at(18, 2), at(18, 3), func(Record) {}); err != nil {
		t.Fatal(err)
	}
	if d.hits["/dl/2026-10-18_delta_CVEs_at_0100Z.zip"] != 0 {
		t.Fatal("a delta older than the window was downloaded")
	}
}

func TestPlanDeltas(t *testing.T) {
	mk := func(day, hh int, eod bool) deltaAsset {
		cov := at(day, hh)
		if eod {
			cov = at(day+1, 0)
		}
		return deltaAsset{name: "x", covers: cov}
	}
	by := map[time.Time][]deltaAsset{
		at(16, 0): {mk(16, 0, true)},
		at(17, 0): {mk(17, 5, false), mk(17, 22, false)}, // no end of day archive yet: stops at 22:00
		at(18, 0): {mk(18, 3, false)},
	}
	plan, covered := planDeltas(by, at(16, 12), at(18, 4))
	if len(plan) != 2 || !covered.Equal(at(17, 22)) {
		t.Fatalf("plan %d covered %v", len(plan), covered)
	}
	// Coverage is capped at the window end.
	if _, covered := planDeltas(by, at(16, 12), at(17, 10)); !covered.Equal(at(17, 10)) {
		t.Fatalf("covered %v", covered)
	}
	// An empty listing covers nothing.
	if plan, covered := planDeltas(nil, at(16, 12), at(17, 10)); len(plan) != 0 || !covered.Equal(at(16, 12)) {
		t.Fatalf("empty: %d %v", len(plan), covered)
	}
}

func TestReadDeltaZipSkipsMisfiledAndForeignEntries(t *testing.T) {
	pub := publishedRecord(t)
	z := deltaZip(t, map[string][]byte{
		"deltaCves/CVE-2026-10001.json": pub,
		"deltaCves/CVE-2026-10009.json": pub, // filed under another id
		"deltaLog.json":                 []byte(`{}`),
	})
	var ids []string
	read, skipped, err := ReadDeltaZip(bytes.NewReader(z), int64(len(z)), func(r Record) { ids = append(ids, r.Vuln.ID) }, nil)
	if err != nil || read != 1 || skipped != 1 || len(ids) != 1 {
		t.Fatalf("read %d skipped %d ids %v err %v", read, skipped, ids, err)
	}
}
