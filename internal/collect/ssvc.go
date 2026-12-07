package collect

import (
	"github.com/openctemio/vulnfeed/internal/cve5"
	"github.com/openctemio/vulnfeed/internal/intel"
)

// observeSSVC records what a CVE List record says about its CISA ADP SSVC
// decision points. Only the CISA ADP container counts: another ADP's
// "ssvc" metric is ignored. A record that no longer carries a usable CISA
// value (rejected, the container or the metric gone, an exploitation value
// outside none/poc/active) leaves the state, so a withdrawn value does not
// linger.
func observeSSVC(state map[string]intel.SSVCEntry, rec cve5.Record) {
	id := rec.Vuln.ID
	if rec.Rejected {
		delete(state, id)
		return
	}
	s, updated, ok := rec.CISASSVC()
	if ok {
		if e, ok := intel.NormalizeSSVC(id, s.Exploitation, s.Automatable, s.TechnicalImpact, updated); ok {
			state[id] = e
			return
		}
	}
	delete(state, id)
}
