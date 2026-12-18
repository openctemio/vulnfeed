package cve5

// Reading the CVE List from its release delta archives.
//
// The CVE Program publishes, every hour, a release with one delta archive
// named "<day>_delta_CVEs_at_<HH>00Z.zip": every record changed since that
// day's midnight baseline, so a later archive of the same day holds all of
// an earlier one's records. After midnight it publishes
// "<day>_delta_CVEs_at_end_of_day.zip" for the whole day. Each archive holds
// the record files under "deltaCves/". Reading the newest archive of each
// day in the window replaces thousands of commit and file requests with a
// few downloads, so a backlog of many hours or days no longer forces the
// baseline read.
//
// An archive is trusted only after its SHA-256 matches the digest the
// release API publishes for it. Anything missing or unusable ends the
// delta coverage there; the caller reads the rest from the commits API.

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxDeltaBytes   = 1 << 30
	maxDeltaEntries = 1_000_000
	maxReleasePages = 6 // 100 releases a page: about 24 hourly releases a day
)

// deltaAsset is one release delta archive and the time up to which it is
// known to hold every change: the hour in its name, or the end of its day.
type deltaAsset struct {
	name, url, sha string
	size           int64
	covers         time.Time
}

type releaseList []struct {
	Assets []struct {
		Name   string `json:"name"`
		Size   int64  `json:"size"`
		Digest string `json:"digest"`
		URL    string `json:"browser_download_url"`
	} `json:"assets"`
}

// deltaAssets lists the delta archives of the days from `from` on, newest
// release first, stopping once the listing reaches earlier days.
func (c *Client) deltaAssets(ctx context.Context, repo string, from time.Time) (map[time.Time][]deltaAsset, error) {
	firstDay := from.UTC().Truncate(24 * time.Hour)
	byDay := map[time.Time][]deltaAsset{}
	for page := 1; page <= maxReleasePages; page++ {
		var rels releaseList
		q := url.Values{"per_page": {"100"}, "page": {strconv.Itoa(page)}}
		if err := c.getJSON(ctx, c.API+"/repos/"+repo+"/releases?"+q.Encode(), &rels); err != nil {
			return nil, err
		}
		oldest := time.Time{}
		for _, rel := range rels {
			for _, a := range rel.Assets {
				m := deltaName.FindStringSubmatch(a.Name)
				if m == nil {
					continue
				}
				day, err := time.Parse("2006-01-02", m[1])
				if err != nil {
					continue
				}
				if oldest.IsZero() || day.Before(oldest) {
					oldest = day
				}
				if day.Before(firstDay) {
					continue
				}
				covers := day.Add(24 * time.Hour)
				if m[3] == "" {
					h, _ := strconv.Atoi(m[2])
					if h > 23 {
						continue
					}
					covers = day.Add(time.Duration(h) * time.Hour)
				}
				sum, ok := strings.CutPrefix(a.Digest, "sha256:")
				if !ok || len(sum) != 64 || a.Size <= 0 || a.Size > maxDeltaBytes {
					continue // unverifiable or oversized: not used
				}
				byDay[day] = append(byDay[day], deltaAsset{name: a.Name, url: a.URL, sha: sum, size: a.Size, covers: covers})
			}
		}
		if len(rels) < 100 || (!oldest.IsZero() && oldest.Before(firstDay)) {
			break
		}
	}
	return byDay, nil
}

// planDeltas picks, for each day from the window start on, the archive that
// reaches furthest, and returns them oldest first with the time up to which
// they cover the window. Coverage must be contiguous from `from`: a day
// without a usable archive, or an archive that stops before the day's end,
// ends it.
func planDeltas(byDay map[time.Time][]deltaAsset, from, to time.Time) ([]deltaAsset, time.Time) {
	covered := from
	var plan []deltaAsset
	for day := from.UTC().Truncate(24 * time.Hour); covered.Before(to) && !day.After(to); day = day.Add(24 * time.Hour) {
		cands := byDay[day]
		sort.Slice(cands, func(i, j int) bool { return cands[i].covers.After(cands[j].covers) })
		if len(cands) == 0 || !cands[0].covers.After(covered) {
			break
		}
		plan = append(plan, cands[0])
		covered = cands[0].covers
		if covered.Before(day.Add(24 * time.Hour)) {
			break
		}
	}
	if covered.After(to) {
		covered = to
	}
	return plan, covered
}

// changedFromDeltas applies the records of the release delta archives that
// cover [from, to) and returns the time up to which they cover it. With no
// usable archive it returns from, applying nothing.
func (c *Client) changedFromDeltas(ctx context.Context, from, to time.Time, fn func(Record)) (time.Time, error) {
	repo, err := c.repo()
	if err != nil {
		return from, err
	}
	byDay, err := c.deltaAssets(ctx, repo, from)
	if err != nil {
		return from, err
	}
	plan, covered := planDeltas(byDay, from, to)
	for i, a := range plan {
		if err := c.readDelta(ctx, a, fn); err != nil {
			// An unreadable archive ends the coverage before its day; the
			// commits API reads from there.
			c.logf("cve5: delta %s unusable: %v", a.name, err)
			if i == 0 {
				return from, nil
			}
			return plan[i-1].covers, nil
		}
	}
	return covered, nil
}

func (c *Client) readDelta(ctx context.Context, a deltaAsset, fn func(Record)) error {
	dir, err := os.MkdirTemp(c.TmpDir, "cve5-delta-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	f, err := os.Create(dir + "/delta.zip")
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if err := c.get(ctx, a.url, false, a.size, func(r io.Reader) error {
		_, err := io.Copy(io.MultiWriter(f, h), r)
		return err
	}); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != a.sha {
		return fmt.Errorf("SHA-256 %s, the release names %s", got, a.sha)
	}
	read, skipped, err := ReadDeltaZip(f, a.size, fn, c.logf)
	if err != nil {
		return err
	}
	c.logf("cve5: delta %s: %d records read, %d skipped", a.name, read, skipped)
	return nil
}

// ReadDeltaZip reads a delta archive of size bytes and calls fn with each
// record in file name order.
func ReadDeltaZip(ra io.ReaderAt, size int64, fn func(Record), logf func(string, ...any)) (read, skipped int, err error) {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return 0, 0, fmt.Errorf("cve5: delta: %w", err)
	}
	if len(zr.File) > maxDeltaEntries {
		return 0, 0, errors.New("cve5: delta with too many entries")
	}
	files := append([]*zip.File(nil), zr.File...)
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	for _, f := range files {
		if f.FileInfo().IsDir() || !recordName.MatchString(f.Name) {
			continue
		}
		if f.UncompressedSize64 > MaxRecordBytes {
			skipped++
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return read, skipped, fmt.Errorf("cve5: delta %s: %w", path.Base(f.Name), err)
		}
		rec, ok, err := Decode(rc)
		rc.Close()
		if err == nil && ok && path.Base(f.Name) != rec.Vuln.ID+".json" {
			err = fmt.Errorf("record %s filed under another id", rec.Vuln.ID)
		}
		switch {
		case err != nil:
			skipped++
			if logf != nil && skipped <= 50 {
				logf("cve5: delta %s skipped: %v", path.Base(f.Name), err)
			}
		case ok:
			read++
			fn(rec)
		}
	}
	return read, skipped, nil
}
