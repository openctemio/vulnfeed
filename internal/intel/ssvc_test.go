package intel

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

var ssvcNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func ssvcState(n int, updated time.Time) map[string]SSVCEntry {
	m := map[string]SSVCEntry{}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("CVE-2025-%05d", 10000+i)
		m[id] = SSVCEntry{CVE: id, Exploitation: "poc", Automatable: "no", TechnicalImpact: "partial", Updated: updated.Format(time.RFC3339)}
	}
	return m
}

func TestNormalizeSSVC(t *testing.T) {
	ts := time.Date(2025, 3, 1, 10, 0, 0, 0, time.UTC)
	e, ok := NormalizeSSVC("CVE-2025-0001", " Active", "YES", "Total ", ts)
	if !ok || e.Exploitation != "active" || e.Automatable != "yes" || e.TechnicalImpact != "total" || e.Updated != "2025-03-01T10:00:00Z" {
		t.Fatalf("%+v %v", e, ok)
	}
	// Unknown automatable / impact are dropped, the entry stays.
	if e, ok := NormalizeSSVC("CVE-2025-0001", "none", "maybe", "huge", ts); !ok || e.Automatable != "" || e.TechnicalImpact != "" {
		t.Fatalf("%+v %v", e, ok)
	}
	// Refused: unknown exploitation, empty, bad id, zero date.
	for name, c := range map[string]struct {
		id, ex string
		at     time.Time
	}{
		"unknown value": {"CVE-2025-0001", "weaponised", ts},
		"empty":         {"CVE-2025-0001", "", ts},
		"bad id":        {"GHSA-xxxx", "active", ts},
		"zero date":     {"CVE-2025-0001", "active", time.Time{}},
	} {
		if _, ok := NormalizeSSVC(c.id, c.ex, "yes", "total", c.at); ok {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestBuildSSVC(t *testing.T) {
	old := ssvcNow.Add(-48 * time.Hour)
	st := ssvcState(MinSSVCRecords, old)
	s, err := BuildSSVC(st, time.Time{}, ssvcNow)
	if err != nil || len(s.Entries) != MinSSVCRecords || !s.AsOf.Equal(old) || s.Version != SSVCVersion {
		t.Fatalf("%v %v", err, s)
	}
	for i := 1; i < len(s.Entries); i++ {
		if s.Entries[i-1].CVE >= s.Entries[i].CVE {
			t.Fatal("not sorted")
		}
	}
	// The data date never goes back below the previous release's.
	if s, _ := BuildSSVC(st, ssvcNow.Add(-time.Hour), ssvcNow); !s.AsOf.Equal(ssvcNow.Add(-time.Hour)) {
		t.Errorf("rolled back: %v", s.AsOf)
	}
	// Never later than now; an entry dated far in the future is dropped, one
	// a few hours ahead is kept but the date is capped.
	st["CVE-2030-00001"] = SSVCEntry{CVE: "CVE-2030-00001", Exploitation: "active", Updated: ssvcNow.Add(72 * time.Hour).Format(time.RFC3339)}
	st["CVE-2030-00002"] = SSVCEntry{CVE: "CVE-2030-00002", Exploitation: "active", Updated: ssvcNow.Add(2 * time.Hour).Format(time.RFC3339)}
	st["CVE-2030-00003"] = SSVCEntry{CVE: "CVE-2030-00003", Exploitation: "weaponised", Updated: old.Format(time.RFC3339)}
	s, err = BuildSSVC(st, time.Time{}, ssvcNow)
	if err != nil || len(s.Entries) != MinSSVCRecords+1 || !s.AsOf.Equal(ssvcNow) {
		t.Fatalf("%v %d %v", err, len(s.Entries), s.AsOf)
	}
}

func TestBuildSSVCGuards(t *testing.T) {
	if _, err := BuildSSVC(ssvcState(MinSSVCRecords-1, ssvcNow), time.Time{}, ssvcNow); !errors.Is(err, ErrEmpty) {
		t.Errorf("below the floor: %v", err)
	}
	if _, err := BuildSSVC(map[string]SSVCEntry{}, time.Time{}, ssvcNow); !errors.Is(err, ErrEmpty) {
		t.Errorf("empty: %v", err)
	}
	if _, err := BuildSSVC(ssvcState(MaxSSVCRecords+1, ssvcNow), time.Time{}, ssvcNow); err == nil {
		t.Error("above the cap")
	}
}

func TestValidSSVCEntryRefusals(t *testing.T) {
	good := SSVCEntry{CVE: "CVE-2025-0001", Exploitation: "active", Automatable: "yes", TechnicalImpact: "total", Updated: "2025-03-01T10:00:00Z"}
	if err := ValidSSVCEntry(good); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*SSVCEntry){
		"id":        func(e *SSVCEntry) { e.CVE = "x" },
		"exploit":   func(e *SSVCEntry) { e.Exploitation = "Active" },
		"automate":  func(e *SSVCEntry) { e.Automatable = "maybe" },
		"impact":    func(e *SSVCEntry) { e.TechnicalImpact = "high" },
		"date":      func(e *SSVCEntry) { e.Updated = "yesterday" },
		"empty set": func(e *SSVCEntry) { e.Exploitation = "" },
	} {
		e := good
		mut(&e)
		if ValidSSVCEntry(e) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
