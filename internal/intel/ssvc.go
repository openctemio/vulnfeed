package intel

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// StreamSSVC is the CISA ADP SSVC stream: the decision points CISA (the
// "Vulnrichment" enrichment of the CVE List) publishes per CVE.
const StreamSSVC = "ssvc"

// SSVC caps and floors (the platform enforces the same).
const (
	MaxSSVCRecords = 400_000
	// MinSSVCRecords is an absolute floor: CISA enriches tens of thousands
	// of CVEs, so fewer means a truncated read or a partial baseline.
	MinSSVCRecords = 5_000

	// SSVCVersion names the entry schema of the stream.
	SSVCVersion = "ssvc/v1"
)

// SSVCAttribution is the attribution of the stream.
const SSVCAttribution = "CISA Vulnrichment (https://github.com/cisagov/vulnrichment), carried through the CVE Program's CVE List"

// Exploitation values the stream carries (CISA's SSVC decision point).
const (
	ExploitationNone   = "none"
	ExploitationPoC    = "poc"
	ExploitationActive = "active"
)

// FutureSlack is how far past now an entry's own date may be.
const FutureSlack = 24 * time.Hour

// SSVCEntry is one CVE's SSVC decision points as CISA publishes them.
// Exploitation is always one of none, poc, active; Automatable and
// TechnicalImpact are empty when CISA's value is not a known one.
type SSVCEntry struct {
	CVE             string `json:"cve"`
	Exploitation    string `json:"exploitation"`
	Automatable     string `json:"automatable,omitempty"`
	TechnicalImpact string `json:"technical_impact,omitempty"`
	// Updated is the CISA ADP container's dateUpdated (RFC 3339, UTC).
	Updated string `json:"updated"`
}

// SSVC is a validated stream: entries sorted by CVE id, the newest
// container date as the data date.
type SSVC struct {
	AsOf    time.Time
	Version string
	Entries []SSVCEntry
}

// NormalizeSSVC maps the free-form decision-point strings of a CVE record
// to the closed vocabulary. ok is false when the id or date is unusable or
// the exploitation value is not one of none, poc, active (the entry is then
// ignored); an unknown automatable or technical impact value is dropped, not
// the entry.
func NormalizeSSVC(cve, exploitation, automatable, technicalImpact string, updated time.Time) (SSVCEntry, bool) {
	if !ValidCVE(cve) || updated.IsZero() {
		return SSVCEntry{}, false
	}
	e := SSVCEntry{CVE: cve, Updated: updated.UTC().Truncate(time.Second).Format(time.RFC3339)}
	switch x := fold(exploitation); x {
	case ExploitationNone, ExploitationPoC, ExploitationActive:
		e.Exploitation = x
	default:
		return SSVCEntry{}, false
	}
	if x := fold(automatable); x == "yes" || x == "no" {
		e.Automatable = x
	}
	if x := fold(technicalImpact); x == "partial" || x == "total" {
		e.TechnicalImpact = x
	}
	return e, true
}

// ValidSSVCEntry checks one entry as a reader (the verifier, the platform)
// does.
func ValidSSVCEntry(e SSVCEntry) error {
	if !ValidCVE(e.CVE) {
		return fmt.Errorf("intel: ssvc entry %q: bad id", e.CVE)
	}
	switch e.Exploitation {
	case ExploitationNone, ExploitationPoC, ExploitationActive:
	default:
		return fmt.Errorf("intel: ssvc entry %s: exploitation %q", e.CVE, e.Exploitation)
	}
	if e.Automatable != "" && e.Automatable != "yes" && e.Automatable != "no" {
		return fmt.Errorf("intel: ssvc entry %s: automatable %q", e.CVE, e.Automatable)
	}
	if e.TechnicalImpact != "" && e.TechnicalImpact != "partial" && e.TechnicalImpact != "total" {
		return fmt.Errorf("intel: ssvc entry %s: technical impact %q", e.CVE, e.TechnicalImpact)
	}
	if _, err := time.Parse(time.RFC3339, e.Updated); err != nil {
		return fmt.Errorf("intel: ssvc entry %s: updated %q", e.CVE, e.Updated)
	}
	return nil
}

// BuildSSVC turns the collector's state into a stream. Invalid entries and
// ones dated more than FutureSlack past now are dropped. The data date is
// the newest container date, never earlier than prevAsOf (so removing the
// newest entry does not roll the stream back) and never later than now.
// Fewer than MinSSVCRecords entries is ErrEmpty; more than MaxSSVCRecords
// is refused.
func BuildSSVC(state map[string]SSVCEntry, prevAsOf, now time.Time) (*SSVC, error) {
	s := &SSVC{Version: SSVCVersion, AsOf: prevAsOf.UTC()}
	for _, e := range state {
		if ValidSSVCEntry(e) != nil {
			continue
		}
		t, _ := time.Parse(time.RFC3339, e.Updated)
		if t.After(now.Add(FutureSlack)) {
			continue
		}
		if t.After(s.AsOf) {
			s.AsOf = t.UTC()
		}
		s.Entries = append(s.Entries, e)
	}
	if s.AsOf.After(now) {
		s.AsOf = now.UTC()
	}
	switch n := len(s.Entries); {
	case n < MinSSVCRecords:
		return nil, fmt.Errorf("%w: ssvc has %d records, the floor is %d", ErrEmpty, n, MinSSVCRecords)
	case n > MaxSSVCRecords:
		return nil, fmt.Errorf("intel: ssvc has %d records, over the cap of %d", n, MaxSSVCRecords)
	}
	sort.Slice(s.Entries, func(i, j int) bool { return s.Entries[i].CVE < s.Entries[j].CVE })
	return s, nil
}

func fold(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
