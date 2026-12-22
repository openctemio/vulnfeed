// Command vulnfeed builds, signs and verifies OpenCTEM vulnerability
// bundles (RFC-066 §5.5), and manages the signing keys.
//
//	vulnfeed build  --out DIR [--prev DIR] [--root-key-id ID] [--allow-mass-change] [--cve-list=false] [--nvd-min-interval D] [--intel=false] [--exploits=false]
//	vulnfeed sign   --dir DIR --keyset FILE --root-key-id ID     (key in $VULNFEED_SIGNING_KEY)
//	vulnfeed verify --dir DIR --root-key-id ID [--applied N] [--allow-expired]
//	vulnfeed cards check DIR
//	vulnfeed keys root-init --out FILE
//	vulnfeed keys gen --out FILE
//	vulnfeed keys sign-keyset --root FILE --key PUBLIC_KEY [--key ...] --version N [--days 180] --out FILE
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/openctemio/vulnfeed/internal/alias"
	"github.com/openctemio/vulnfeed/internal/bundle"
	"github.com/openctemio/vulnfeed/internal/card"
	"github.com/openctemio/vulnfeed/internal/collect"
	"github.com/openctemio/vulnfeed/internal/cve5"
	"github.com/openctemio/vulnfeed/internal/dsse"
	"github.com/openctemio/vulnfeed/internal/exploits"
	"github.com/openctemio/vulnfeed/internal/intel"
	"github.com/openctemio/vulnfeed/internal/nvd"
	"github.com/openctemio/vulnfeed/internal/vulnid"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "vulnfeed:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: vulnfeed build|sign|verify|cards|keys ...")
	}
	switch args[0] {
	case "build":
		return cmdBuild(ctx, args[1:])
	case "sign":
		return cmdSign(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "keys":
		return cmdKeys(args[1:])
	case "cards":
		return cmdCards(args[1:])
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func logf(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }

func cmdBuild(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	out := fs.String("out", "", "output directory")
	prevDir := fs.String("prev", "", "previous release (verified before use)")
	root := fs.String("root-key-id", os.Getenv("VULNFEED_ROOT_KEY_ID"), "pinned root key id")
	mass := fs.Bool("allow-mass-change", false, "publish even when the guard refuses")
	trial := fs.Duration("trial-since", 0, "without --prev: read only CVEs modified in this window (a trial, never published)")
	nvdEvery := fs.Duration("nvd-min-interval", 2*time.Hour, "read NVD changes at most this often (a build in between keeps NVD's cursor)")
	cveList := fs.Bool("cve-list", true, "also read the CVE List (GitHub API token in $GITHUB_TOKEN raises the rate limit)")
	intelOn := fs.Bool("intel", true, "also read CISA KEV, FIRST EPSS and the CISA ADP SSVC values into the signed side manifest")
	exploitsOn := fs.Bool("exploits", true, "with --intel: also read the exploit evidence sources (Metasploit, nuclei templates, Exploit-DB, PoC-in-GitHub) into the exploits stream")
	cardsDir := fs.String("cards", "", "directory of advisory cards (reviewed ones are published in the side manifest; empty: the previous release's cards are carried forward)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("build: --out is required")
	}
	now := time.Now().UTC()
	var prev *bundle.Snapshot
	var prevAliases *bundle.AliasManifest
	var prevVulnIDs *bundle.VulnIDManifest
	var prevIntel *bundle.IntelManifest
	var prevExploitsState *bundle.ExploitsState
	state := map[string]alias.Obs{}
	if *prevDir != "" {
		v, err := bundle.VerifyDir(*prevDir, bundle.VerifyOptions{PinnedRoot: *root, Now: now, AllowExpired: true, SkipRecordChk: true})
		if err != nil {
			return fmt.Errorf("previous release: %w", err)
		}
		if prev, err = bundle.ReadRecords(*prevDir, v.Snapshot); err != nil {
			return fmt.Errorf("previous release: %w", err)
		}
		logf("previous release: sequence %d, %d vulnerabilities", prev.Sequence, len(prev.Vulns))
		if prevAliases, err = bundle.VerifyAliases(*prevDir, v.KeySet, v.Latest.Sequence); err != nil {
			return fmt.Errorf("previous release: %w", err)
		}
		if prevAliases == nil {
			logf("previous release has no alias dictionary: its learner state starts empty (a CVE List baseline read fills it)")
		} else if state, err = bundle.ReadAliasState(*prevDir, prevAliases); err != nil {
			return fmt.Errorf("previous release: %w", err)
		}
		// A previous map that does not verify is ignored: the version
		// restarts at the release sequence, which only grows.
		if prevVulnIDs, err = bundle.VerifyVulnIDs(*prevDir, v.KeySet, v.Latest.Sequence); err != nil {
			logf("previous vulnerability id map ignored: %v", err)
			prevVulnIDs = nil
		}
		// Likewise the previous KEV/EPSS side manifest: without it nothing is
		// carried forward and the shrink guards have no baseline.
		if prevIntel, err = bundle.VerifyIntel(*prevDir, v.KeySet, v.Latest.Sequence); err != nil {
			logf("previous KEV/EPSS manifest ignored: %v", err)
			prevIntel = nil
		}
		// The exploits source state only saves downloads (conditional
		// requests): one that does not verify is ignored.
		if prevExploitsState, err = bundle.VerifyExploitsState(*prevDir, v.KeySet, v.Latest.Sequence); err != nil {
			logf("previous exploits source state ignored: %v", err)
			prevExploitsState = nil
		}
	}
	opt := collect.Options{Now: now, AllowMassChange: *mass, Since: sinceOf(now, *trial), NVDMinInterval: *nvdEvery,
		AliasState: state, Log: logf}
	if *cveList && *intelOn {
		// The SSVC state starts from the previous release's stream. Without
		// one (the first release with the stream, or one that does not
		// verify) only a full CVE List read can fill it.
		opt.SSVC = map[string]intel.SSVCEntry{}
		if s := prevIntel.Stream(intel.StreamSSVC); s != nil {
			ents, err := bundle.ReadSSVC(*prevDir, s)
			if err != nil {
				logf("previous SSVC stream ignored: %v", err)
			}
			for _, e := range ents {
				opt.SSVC[e.CVE] = e
			}
			opt.ForceBaseline = err != nil
		} else if prev != nil {
			logf("previous release has no SSVC stream: reading the CVE List baseline to fill it")
			opt.ForceBaseline = true
		}
	}
	// A learner state from before evidence sources were recorded holds its
	// learned names (they count as one source): one baseline read records
	// the source of every pair.
	if *cveList && alias.NeedsSources(state) {
		logf("alias learner state has no evidence sources: reading the CVE List baseline to record them")
		opt.ForceBaseline = true
	}
	if *cveList {
		c := cve5.NewClient(os.Getenv("GITHUB_TOKEN"))
		c.Log = logf
		opt.CVEList = c
	}
	next, err := collect.Build(ctx, prev, nvd.NewClient(os.Getenv("NVD_API_KEY")), opt)
	if err != nil {
		return err
	}
	entries, stats, err := collect.Aliases(next, state)
	if err != nil {
		return err
	}
	if !*mass {
		if err := collect.CheckMassChange(prev, next); err != nil {
			return err
		}
	}
	if err := next.Validate(); err != nil {
		return err
	}
	snap, delta, _, err := bundle.Write(*out, prev, next, bundle.WriteOptions{Now: now,
		Collector: bundle.Collector{Version: version, Commit: os.Getenv("GITHUB_SHA")}})
	if err != nil {
		return err
	}
	am, err := bundle.WriteAliases(*out, next.Sequence, prevAliases, entries, state, stats, now)
	if err != nil {
		return err
	}
	buildVulnIDs(ctx, *out, next.Sequence, prevVulnIDs, now)
	if *intelOn {
		var ex *exploitsInput
		if *exploitsOn {
			ex = &exploitsInput{state: prevExploitsState}
		}
		buildIntel(ctx, *out, next.Sequence, *prevDir, prevIntel, *cardsDir, opt.SSVC, ex, now)
	}
	if err := bundle.CheckAssetCount(*out); err != nil {
		return err
	}
	logf("built sequence %d: %d vulnerabilities, %d ranges, %d products", snap.Sequence, snap.Stats.Vulns, snap.Stats.Ranges, snap.Stats.Products)
	logf("alias dictionary v%d: %d entries; %d published CVEs read: %d resolved (%d by CNA names, %d of them through an entry), %d unresolvable, %d unresolved; coverage %.1f%%",
		am.Version, len(entries), stats.Published, stats.Resolved, stats.ResolvedByName, stats.ResolvedByEntry, stats.Unresolvable, stats.Unresolved, 100*stats.Coverage)
	if delta != nil {
		logf("delta from %d: %d vulnerabilities, +%d -%d ranges", delta.BaseSequence, delta.Stats.Vulns, delta.Stats.RangesAdded, delta.Stats.RangesRemoved)
	}
	return nil
}

// buildVulnIDs writes the optional vulnerability id map. A failure is
// logged and the release goes out without it (platforms treat it as
// optional).
func buildVulnIDs(ctx context.Context, out string, sequence uint64, prev *bundle.VulnIDManifest, now time.Time) {
	c := vulnid.NewClient()
	c.Log = logf
	entries, stats, err := c.Fetch(ctx)
	if err == nil {
		var m *bundle.VulnIDManifest
		if m, err = bundle.WriteVulnIDs(out, sequence, prev, entries, stats, now); err == nil {
			logf("vulnerability id map v%d: %d entries from %d advisories (%d over-broad, %d without a CVE omitted)",
				m.Version, stats.Published, stats.Advisories, stats.OverBroad, stats.NoCVE)
			return
		}
	}
	_ = os.Remove(filepath.Join(out, bundle.VulnIDsEntriesFile))
	_ = os.Remove(filepath.Join(out, "vulnids.manifest.json"))
	logf("vulnerability id map skipped (the release is published without it): %v", err)
}

// buildIntel writes the optional KEV/EPSS side manifest. A source that cannot
// be read or fails its checks is carried forward from the previous release
// (with its older data date); a failure never fails the build.
func buildIntel(ctx context.Context, out string, sequence uint64, prevDir string, prev *bundle.IntelManifest, cardsDir string, ssvc map[string]intel.SSVCEntry, ex *exploitsInput, now time.Time) {
	c := intel.NewClient()
	c.Log = logf
	var in bundle.IntelInput
	var err error
	if cardsDir != "" {
		if in.Cards, err = publishedCards(cardsDir, prevDir, prev, now); err != nil {
			logf("cards not published (the previous copy is carried forward): %v", err)
			in.Cards = nil
		}
	}
	if in.KEV, err = c.FetchKEV(ctx); err != nil {
		logf("KEV not read (the previous copy is carried forward): %v", err)
		in.KEV = nil
	}
	// EPSS publishes once a day: skip the download when the previous
	// release already holds today's scores.
	if s := prev.Stream(intel.StreamEPSS); s != nil && now.Sub(s.AsOf) < 20*time.Hour {
		logf("EPSS: the previous release is from %s; not read again", s.AsOf.Format(time.RFC3339))
	} else if in.EPSS, err = c.FetchEPSS(ctx); err != nil {
		logf("EPSS not read (the previous copy is carried forward): %v", err)
		in.EPSS = nil
	}
	if ssvc != nil {
		var prevAsOf time.Time
		if s := prev.Stream(intel.StreamSSVC); s != nil {
			prevAsOf = s.AsOf
		}
		if in.SSVC, err = intel.BuildSSVC(ssvc, prevAsOf, now); err != nil {
			logf("SSVC not published (the previous copy is carried forward): %v", err)
			in.SSVC = nil
		}
	}
	var exState []exploits.SourceState
	if ex != nil {
		in.Exploits, exState = collectExploits(ctx, prevDir, prev, ex.state, now)
	}
	m, notes, err := bundle.WriteIntel(out, sequence, now, in, prevDir, prev)
	for _, n := range notes {
		logf("intel: %s", n)
	}
	if err != nil || m == nil {
		_ = os.Remove(filepath.Join(out, bundle.IntelFileName(intel.StreamKEV)))
		_ = os.Remove(filepath.Join(out, bundle.IntelFileName(intel.StreamEPSS)))
		_ = os.Remove(filepath.Join(out, bundle.IntelFileName(intel.StreamSSVC)))
		_ = os.Remove(filepath.Join(out, bundle.IntelFileName(card.StreamName)))
		_ = os.Remove(filepath.Join(out, bundle.IntelFileName(exploits.StreamName)))
		_ = os.Remove(filepath.Join(out, "intel.manifest.json"))
		logf("KEV/EPSS manifest skipped (the release is published without it): %v", err)
		return
	}
	for _, s := range m.Streams {
		logf("intel %s: %d records, data date %s, version %s", s.Name, s.File.Records, s.AsOf.Format(time.RFC3339), s.Version)
	}
	if ex != nil {
		writeExploitsState(out, sequence, m, in.Exploits, exState, now)
	}
}

// exploitsInput is what the previous release gives the exploits collector
// besides its stream.
type exploitsInput struct {
	state *bundle.ExploitsState
}

// collectExploits reads the exploit evidence sources and merges them with
// the previous release's stream (per source: a failed or refused source keeps
// its previous entries). The source state is returned for the state file.
func collectExploits(ctx context.Context, prevDir string, prev *bundle.IntelManifest, state *bundle.ExploitsState, now time.Time) (*exploits.Stream, []exploits.SourceState) {
	var p exploits.Previous
	if s := prev.Stream(exploits.StreamName); s != nil && !s.AsOf.After(now.Add(bundle.FutureSkew)) {
		ents, err := bundle.ReadExploits(prevDir, s)
		if err != nil {
			logf("previous exploits stream ignored (every source is read in full): %v", err)
		} else {
			p = exploits.Previous{Entries: ents, AsOf: s.AsOf, State: state.For(s.File.SHA256)}
		}
	}
	c := exploits.NewClient()
	c.Log = logf
	res, notes := exploits.Collect(ctx, c, exploits.NewGitHubRepos(os.Getenv("GITHUB_TOKEN")), exploits.Sources, p, now)
	for _, n := range notes {
		logf("exploits: %s", n)
	}
	return res.Stream, res.State
}

// writeExploitsState writes the source state for the next build. The
// validators are kept only when the stream this build collected is the one
// published; otherwise (the manifest carried an older copy) they would not
// describe the published entries and are dropped, so the next build reads
// every source in full.
func writeExploitsState(out string, sequence uint64, m *bundle.IntelManifest, collected *exploits.Stream, state []exploits.SourceState, now time.Time) {
	s := m.Stream(exploits.StreamName)
	if s == nil {
		return
	}
	if collected == nil || !s.FetchedAt.Equal(now.UTC().Truncate(time.Second)) {
		for i := range state {
			state[i].Validators = exploits.Validators{}
		}
	}
	if err := bundle.WriteExploitsState(out, sequence, now, s.File.SHA256, state); err != nil {
		logf("exploits source state not written (the next build reads every source in full): %v", err)
	}
}

// publishedCards reads the cards directory and returns the cards to
// publish (reviewed or withdrawn), refusing a set that drops or rolls back a
// card the previous release published.
func publishedCards(dir, prevDir string, prev *bundle.IntelManifest, now time.Time) ([]*card.Card, error) {
	all, err := card.LoadDir(dir, now)
	if err != nil {
		return nil, err
	}
	reviewers, err := card.LoadReviewers(filepath.Join(dir, card.ReviewersFile))
	if err != nil {
		return nil, err
	}
	if err := card.CheckReviewers(all, reviewers); err != nil {
		return nil, err
	}
	var pub []*card.Card
	for _, c := range all {
		if c.Published() {
			pub = append(pub, c)
		} else {
			logf("card %s is %s: not published", c.ID, c.Review.State)
		}
	}
	switch s := prev.Stream(card.StreamName); {
	case s == nil:
		// The pull request check compares every change with the base
		// branch (cards check --base); here there is no release to compare.
		logf("cards: the previous release has no cards stream; only the repository check guards against a dropped card")
	case s.AsOf.After(now.Add(bundle.FutureSkew)):
		logf("cards: the previous release's cards are dated in the future (platforms refused that manifest); not used as the baseline")
	default:
		old, err := bundle.ReadCards(prevDir, s, now)
		if err != nil {
			return nil, fmt.Errorf("previous cards: %w", err)
		}
		if err := card.CheckSuccessor(old, pub); err != nil {
			return nil, err
		}
	}
	if len(pub) == 0 {
		return nil, errors.New("no reviewed card")
	}
	return pub, nil
}

// cmdCards validates a cards directory (the check a card pull request
// runs): every card, published or still in review, every reviewer in the
// allowlist, and with --base (the cards directory of the base branch) the
// same successor rules the builder applies: no published card dropped,
// rolled back or changed without a new revision.
func cmdCards(args []string) error {
	if len(args) < 1 || args[0] != "check" {
		return errors.New("usage: vulnfeed cards check [--base BASEDIR] DIR")
	}
	fs := flag.NewFlagSet("cards check", flag.ContinueOnError)
	base := fs.String("base", "", "cards directory of the base branch")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: vulnfeed cards check [--base BASEDIR] DIR")
	}
	dir := fs.Arg(0)
	cs, err := card.LoadDir(dir, time.Now())
	if err != nil {
		return err
	}
	reviewers, err := card.LoadReviewers(filepath.Join(dir, card.ReviewersFile))
	if err != nil {
		return err
	}
	if err := card.CheckReviewers(cs, reviewers); err != nil {
		return err
	}
	if *base != "" {
		old, err := card.LoadDirUnchecked(*base)
		if err != nil {
			return fmt.Errorf("base cards: %w", err)
		}
		if err := card.CheckSuccessor(published(old), published(cs)); err != nil {
			return err
		}
	}
	for _, c := range cs {
		logf("%s r%d %s (%s, %d vulnerabilities): ok", c.ID, c.Revision, c.Review.State, c.Exploitation.Status, len(c.Vulns))
	}
	logf("%d cards valid", len(cs))
	return nil
}

func published(cs []*card.Card) []*card.Card {
	var out []*card.Card
	for _, c := range cs {
		if c.Published() {
			out = append(out, c)
		}
	}
	return out
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	dir := fs.String("dir", "", "bundle directory")
	keyset := fs.String("keyset", "keys/keyset.dsse.json", "key set envelope")
	root := fs.String("root-key-id", os.Getenv("VULNFEED_ROOT_KEY_ID"), "pinned root key id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("VULNFEED_SIGNING_KEY")))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("sign: VULNFEED_SIGNING_KEY must be a base64 32-byte Ed25519 seed")
	}
	ks, err := os.ReadFile(*keyset)
	if err != nil {
		return err
	}
	return bundle.Sign(*dir, ed25519.NewKeyFromSeed(seed), ks, *root, time.Now())
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	dir := fs.String("dir", "", "bundle directory")
	root := fs.String("root-key-id", os.Getenv("VULNFEED_ROOT_KEY_ID"), "pinned root key id")
	applied := fs.Uint64("applied", 0, "last applied sequence")
	expired := fs.Bool("allow-expired", false, "accept an expired bundle")
	if err := fs.Parse(args); err != nil {
		return err
	}
	v, err := bundle.VerifyDir(*dir, bundle.VerifyOptions{PinnedRoot: *root, AppliedSeq: *applied, Now: time.Now(), AllowExpired: *expired})
	if err != nil {
		return err
	}
	if bundle.HasV2(*dir) {
		if err := bundle.VerifyV2(*dir, v.KeySet, time.Now()); err != nil {
			return err
		}
		logf("verified bundle v2 (sequence %d)", v.Latest.Sequence)
	}
	am, err := bundle.VerifyAliases(*dir, v.KeySet, v.Latest.Sequence)
	if err != nil {
		return err
	}
	if am != nil {
		if _, err := bundle.ReadAliasEntries(*dir, am); err != nil {
			return err
		}
		if _, err := bundle.ReadAliasState(*dir, am); err != nil {
			return err
		}
		logf("verified alias dictionary v%d (%d entries, coverage %.1f%%)", am.Version, am.Files[0].Records, 100*am.Stats.Coverage)
	}
	vm, err := bundle.VerifyVulnIDs(*dir, v.KeySet, v.Latest.Sequence)
	if err != nil {
		return err
	}
	if vm != nil {
		if _, err := bundle.ReadVulnIDEntries(*dir, vm); err != nil {
			return err
		}
		logf("verified vulnerability id map v%d (%d entries)", vm.Version, vm.Files[0].Records)
	}
	im, err := bundle.VerifyIntel(*dir, v.KeySet, v.Latest.Sequence)
	if err != nil {
		return err
	}
	if im != nil {
		// The platform's rule: one stream dated in the future refuses the
		// whole manifest, so such a release must never ship.
		if err := im.CheckDates(time.Now()); err != nil {
			return err
		}
		for i := range im.Streams {
			s := &im.Streams[i]
			var n int
			switch s.Name {
			case intel.StreamKEV:
				e, err := bundle.ReadKEV(*dir, s)
				if err != nil {
					return err
				}
				n = len(e)
			case intel.StreamEPSS:
				e, err := bundle.ReadEPSS(*dir, s)
				if err != nil {
					return err
				}
				n = len(e)
			case intel.StreamSSVC:
				e, err := bundle.ReadSSVC(*dir, s)
				if err != nil {
					return err
				}
				n = len(e)
			case exploits.StreamName:
				e, err := bundle.ReadExploits(*dir, s)
				if err != nil {
					return err
				}
				n = len(e)
			case card.StreamName:
				e, err := bundle.ReadCards(*dir, s, time.Now())
				if err != nil {
					return err
				}
				n = len(e)
			default:
				logf("intel stream %q is not known to this tool: skipped", s.Name)
				continue
			}
			logf("verified %s (%d records, data date %s)", s.Name, n, s.AsOf.Format(time.RFC3339))
		}
	}
	st, err := bundle.VerifyExploitsState(*dir, v.KeySet, v.Latest.Sequence)
	if err != nil {
		return err
	}
	if st != nil {
		logf("verified exploits source state (%d sources)", len(st.Sources))
	}
	logf("verified sequence %d (snapshot %d vulnerabilities, %d ranges; key set v%d)", v.Latest.Sequence,
		v.Snapshot.Stats.Vulns, v.Snapshot.Stats.Ranges, v.KeySet.Version)
	return nil
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func cmdKeys(args []string) error {
	if len(args) == 0 {
		return errors.New("keys: root-init|gen|sign-keyset")
	}
	switch args[0] {
	case "root-init", "gen":
		fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
		out := fs.String("out", "", "file to write the private seed to (mode 0600; keep a root offline)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *out == "" {
			return errors.New("keys: --out is required")
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Printf("key id:     %s\npublic key: %s\nseed file:  %s\n", dsse.KeyID(pub), base64.StdEncoding.EncodeToString(pub), *out)
		return nil
	case "sign-keyset":
		fs := flag.NewFlagSet("sign-keyset", flag.ContinueOnError)
		rootFile := fs.String("root", "", "root seed file")
		ver := fs.Uint64("version", 0, "key set version (higher than the current one)")
		days := fs.Int("days", 180, "validity in days (at most 180)")
		out := fs.String("out", "keys/keyset.dsse.json", "output")
		var keys multi
		fs.Var(&keys, "key", "base64 public key of an online signing key (repeatable)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		raw, err := os.ReadFile(*rootFile)
		if err != nil {
			return err
		}
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return errors.New("keys: the root file is not a base64 32-byte seed")
		}
		pubs := make([]ed25519.PublicKey, 0, len(keys))
		for _, k := range keys {
			b, err := base64.StdEncoding.DecodeString(k)
			if err != nil || len(b) != ed25519.PublicKeySize {
				return fmt.Errorf("keys: %q is not a base64 Ed25519 public key", k)
			}
			pubs = append(pubs, b)
		}
		env, err := dsse.SignKeySet(ed25519.NewKeyFromSeed(seed), *ver, time.Now(), time.Duration(*days)*24*time.Hour, pubs)
		if err != nil {
			return err
		}
		return os.WriteFile(*out, env, 0o644)
	}
	return fmt.Errorf("keys: unknown command %q", args[0])
}

func sinceOf(now time.Time, d time.Duration) time.Time {
	if d <= 0 {
		return time.Time{}
	}
	return now.Add(-d)
}
