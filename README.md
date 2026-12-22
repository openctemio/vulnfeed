# vulnfeed

The vulnerability collector of [OpenCTEM](https://github.com/openctemio/openctem).
Every hour it reads what the public vulnerability sources changed, normalises them into
OpenCTEM's corpus model (products, vulnerabilities and affected version
ranges), validates every record, signs the result and publishes it as a
GitHub Release (in vulnfeed-bundles). OpenCTEM platforms never call the sources themselves: they
download (or, air-gapped, upload) a bundle, verify it and import it.

Design: OpenCTEM RFC-066 §5.5, *Feed: collector and signed bundles*.

## Feed and releases

This repository is the code of the collector. The data it produces is published
elsewhere:

| What | Where | Tags |
|---|---|---|
| The collector software | this repository's releases | `vX.Y.Z` (software version; linux amd64 and arm64 binaries, `SHA256SUMS` signed keyless with cosign) |
| The vulnerability feed | [openctemio/vulnfeed-bundles](https://github.com/openctemio/vulnfeed-bundles) releases | `v1-N`: bundle format v1, sequence N; the release title carries the UTC date |

A workflow in vulnfeed-bundles checks out this repository at a pinned
version, builds the collector, and builds, signs, verifies and publishes a
bundle every hour. Splitting code from data keeps the software's release
history readable and lets the feed be published with the repository's own
token.

Transition (dated plan): until the platform release whose default feed URL is
`https://github.com/openctemio/vulnfeed-bundles/releases` has been out for 30 days,
`.github/workflows/publish.yml` here mirrors the latest feed release into this
repository's releases (verified with the pinned root key, not re-signed), so
installs on the old default keep working. After that a pull request removes the
mirror and the old `v1-N` releases here. Nothing new is signed in this repository.

## How a release is built and signed

The hourly workflow of vulnfeed-bundles runs this collector in three jobs.
Only the last one holds the signing key; the job that talks to the sources
never sees it.

```mermaid
sequenceDiagram
  autonumber
  box Sources, read over HTTPS only
  participant SRC as NVD, CVE List (with the CISA ADP SSVC values), CISA KEV, FIRST EPSS, advisory database, exploit evidence sources
  end
  box vulnfeed-bundles workflow
  participant PF as preflight (publish environment)
  participant B as build (no signing key)
  participant P as publish (publish environment, VULNFEED_SIGNING_KEY)
  end
  participant R as vulnfeed-bundles releases
  PF->>PF: VULNFEED_SIGNING_KEY set, keys/keyset.dsse.json names keys/root-keyid.txt and is not expired
  B->>R: gh release download (latest), else the legacy repository, else fail
  B->>B: vulnfeed build --prev: bundle.VerifyDir against the pinned root (expired allowed)
  B->>SRC: collect.Build reads NVD and CVE List changes since the previous build
  B->>B: merge, collect.Aliases, Snapshot.Validate, removal guard 2 percent
  B->>B: bundle.Write snapshot, delta and v2 chunks, WriteAliases
  B->>SRC: buildVulnIDs (advisory database), buildIntel (KEV, EPSS, SSVC, exploit evidence)
  B->>B: a failed side source is skipped or carried forward, never fails the build
  B->>P: upload-artifact out/ (unsigned)
  P->>P: vulnfeed sign: key must be listed in the key set, DSSE-sign pointer and manifests, copy the key set
  P->>P: vulnfeed verify --dir out, as a platform verifies
  P->>R: publish-release.sh: draft, upload missing assets, publish
  P->>R: delete releases beyond the newest 72
```

- `vulnfeed sign` refuses a key that is not in the key set the pinned root
  signed (`bundle.Sign`). Optional manifests (delta, aliases, vulnerability
  ids, KEV and EPSS, the exploits source state) are signed when present.
- `--allow-mass-change` (the workflow's `allow_mass_change` input) is the only
  way past the removal guard; use it only after checking the source.
- Platforms read `releases/latest`, which never names a draft, so a
  half-uploaded release is never imported.

How a platform downloads and verifies a release:
[Feed delivery](https://docs.openctem.io/how-it-works/vulnerability-intel/feed-delivery/)
on docs.openctem.io.

## Using it with your platform

Nothing is installed on your hosts: the platform downloads (or, air-gapped,
reads) a release of the feed, verifies it against the root key id it pins and
imports it. The official root key id is built into the platform; set
`VULNFEED_ROOT_KEY_ID` only to trust a feed you sign yourself. Setup,
air-gapped use and how to check the import:
[Vulnerability and program feeds](https://docs.openctem.io/operations/feeds/)
on docs.openctem.io.

## What a feed release contains

| Asset | Content |
|---|---|
| `latest.dsse.json` | signed pointer: sequence, tag, snapshot and delta manifests, expiry |
| `snapshot.manifest.dsse.json` | signed manifest of the full snapshot (files, SHA-256, sizes, record counts, sources, stats) |
| `snapshot-{products,vulns,ranges}.jsonl.gz` | the full corpus |
| `delta.manifest.dsse.json`, `delta-*.jsonl.gz` | what changed since the previous sequence (each touched vulnerability with its complete new range set) |
| `keyset.dsse.json` | the key set the manifests are signed under |
| `aliases.manifest.dsse.json` | signed manifest of the alias dictionary: the bundle sequence it belongs to, the dictionary version (the release sequence the entries last changed in, so it only grows), the files below (SHA-256, sizes, counts) and the coverage stats |
| `aliases.jsonl.gz` | the alias dictionary: CNA vendor/product names (and alternate CPE products) → canonical CPE product |
| `aliases-state.jsonl.gz` | what each published CVE List record says about product identity (the learner's input, carried from release to release) |
| `vulnids.manifest.dsse.json` | optional signed manifest of the vulnerability id alias map (see below) |
| `vulnids.jsonl.gz` | the vulnerability id alias map: GHSA / OSV advisory id → the one CVE it aliases |
| `intel.manifest.dsse.json` | optional signed side manifest of the exploitation signals (see "KEV and EPSS side manifest") |
| `intel-kev.jsonl.gz`, `intel-epss.jsonl.gz`, `intel-ssvc.jsonl.gz`, `intel-exploits.jsonl.gz` | the CISA KEV catalog, the FIRST EPSS scores, the CISA ADP SSVC values and the exploit evidence, one entries file per stream |
| `exploits-state.dsse.json` | signed collector state of the exploit evidence sources (cache validators, last read, count and status per source); read by the next build, not by platforms |
| `latest.v2.dsse.json` | bundle v2: signed pointer that pins the digest of each v2 manifest |
| `snapshot.v2.manifest.dsse.json`, `delta.v2.manifest.dsse.json` | bundle v2: signed manifests listing, per record stream (`products`, `vulns`, `ranges`), the chunks with SHA-256, sizes, record counts and first and last record id |
| `sha256-<hex>.jsonl.gz` | bundle v2 chunks: gzip JSON Lines of the same records as v1, named by their digest |

Bundle v2 (OpenCTEM RFC-070) carries the same records as v1 in chunks of
about 8,000 records (at most 20,000, the platform importer's cap), split by
record id at content-defined boundaries: the same data always gives the same
chunks, and a changed, added or removed vulnerability changes only the chunk
that holds it (and at most its neighbour), so a consumer fetches and applies
only the chunks it does not have. It is signed with the same keys
and key set as v1. v1 stays in every release for one release cycle and is
then removed; read v2 with the `pkg/transfer/bundle` consumer of the
OpenCTEM SDK. `vulnfeed verify` checks both formats.

A platform reads
`https://github.com/openctemio/vulnfeed-bundles/releases/latest/download/latest.dsse.json`
and the files of the release it names.

Cadence: a release every hour. Its delta is what changed in that hour;
a platform that applied the previous release applies only the delta, one
that fell behind takes the snapshot. The last 72 releases (three days) are
kept; a bundle expires 7 days after it was made.

Record formats (one JSON object per line):

```json
{"key":"cpe:a:f5:nginx","part":"a","vendor":"f5","name":"nginx","cpe_vendor":"f5","cpe_product":"nginx"}
{"id":"CVE-2021-23017","status":"Modified","published":"…","modified":"…","description":"…","cvss":{"version":"3.1","score":7.7,"vector":"CVSS:3.1/…"},"severity":"high","cwes":["CWE-193"]}
{"vuln":"CVE-2021-23017","product":"cpe:a:f5:nginx","scheme":"generic","start":"0.6.18","start_incl":true,"end":"1.20.1","end_incl":false,"edition":"","target":"","source":"nvd"}
```

A range is an exact version, or a start and/or end bound with inclusive
flags, or neither ("all versions"); a vulnerability is affected when any of
its ranges covers the version. `condition` names a platform the product must
run on.

## Sources

Every stream of the feed, with its upstream, the fields taken, how often it
is refreshed, its licence or attribution and the guards that protect the
release. Only the hosts named here are contacted, over HTTPS. The terms of
each source are in `NOTICE`.

| Stream | Upstream | Fields taken | Refresh | Licence or attribution | Guards |
|---|---|---|---|---|---|
| Corpus: CVE records and ranges | NVD CVE API 2.0 | CVE id, state, dates, description, CVSS score and vector, severity, CWEs, CPE configurations as ranges | Release every hour; NVD read at most every 2 hours (`--nvd-min-interval`) | Work of the U.S. government; NVD terms of use. "This product uses data from the NVD API but is not endorsed or certified by the NVD." | Every record validated; a release that would drop more than 2 percent of the stored ranges (at least 500) is refused unless `--allow-mass-change` is set; a failed NVD read keeps the NVD cursor |
| Corpus: CVE records and ranges | CVE List (CVE JSON 5.x, `CVEProject/cvelistV5`) | CNA record: state, description, dates, CNA score, CWEs, affected products and versions as ranges | Every hour: records in the hourly release delta archives that cover the window since the previous build, the rest from commits; the daily baseline archive for a first build or a window neither covers | CVE Program terms of use; CVE is a registered trademark of The MITRE Corporation | Each record checked against its git blob id; the baseline checked against its published SHA-256; same removal guard as above |
| `kev` | CISA Known Exploited Vulnerabilities catalog (`www.cisa.gov`, then the cisagov mirror on GitHub when the first refuses the runner) | CVE id, vendor, product, name, description, date added, due date, ransomware use, notes, CWEs | Every release (full list, about 1.5 thousand rows) | Work of the U.S. government (public domain) | Fewer than 500 entries refused; fewer than 90 percent of the previous release's count refused; at most 20,000 |
| `epss` | FIRST EPSS (`epss.empiricalsecurity.com`, daily gzipped CSV) | CVE id, score, percentile | Read once a day; a build whose previous release holds scores from the last 20 hours carries them forward | "EPSS, Forum of Incident Response and Security Teams" (first.org/epss) | Fewer than 100,000 rows refused; fewer than 90 percent of the previous count refused; at most 1,500,000 |
| `ssvc` | CISA ADP container of the CVE List records (CISA Vulnrichment) | CVE id, exploitation (`none`, `poc`, `active`), automatable, technical impact, and the container's update time. Another ADP's SSVC is ignored | Every release: the previous stream plus the CVE List records read that hour; a first release reads the baseline | "CISA Vulnrichment" (github.com/cisagov/vulnrichment) | Fewer than 5,000 entries refused; more than 400,000 refused; an unknown exploitation value drops the entry |
| `exploits` | Metasploit Framework module metadata (`rapid7/metasploit-framework`, `db/modules_metadata_base.json`) | CVE id, module full name, module type (`exploit` gives tier `weaponised`, `auxiliary` gives `poc_public`), rank, disclosure date, link to the module file | Every release, conditional request (unchanged: 304, nothing downloaded) | BSD-3-Clause | Fewer than 1,500 entries refused; more than 60,000 refused; a module naming more than 10 CVEs left out |
| `exploits` | nuclei-templates (`projectdiscovery/nuclei-templates`, `cves.json`) | CVE id, template path, protocol directory, link to the template (tier `poc_public`) | As above | MIT | Fewer than 2,500 entries refused; more than 60,000 refused |
| `exploits` | Exploit-DB (`files_exploits.csv` of the Exploit-DB repository on GitLab) | Facts and a link only: Exploit-DB id, CVE id, publication date, type, platform, verified flag (verified gives `poc_public`, unverified `poc_claimed`). Never the title, the author or the exploit itself | As above | Facts and links only (the repository is GPL-2.0-or-later; the site's terms do not allow copying its content) | Fewer than 15,000 entries refused; more than 200,000 refused; an entry naming more than 10 CVEs left out |
| `exploits` | PoC-in-GitHub (`nomi-sec/PoC-in-GitHub`, `README.md` index) | CVE id and the `owner/repository` name of each listed repository, with its GitHub link (tier `poc_claimed`, low weight: not reviewed, may be fake) | As above | CC0-1.0 | Fewer than 10,000 entries refused; more than 400,000 refused; at most 20 repositories per CVE |
| `vulnids`: advisory id map | GitHub Advisory Database, reviewed advisories (`github/advisory-database`) | Advisory id (GHSA, or an OSV id such as `PYSEC-`, `GO-`, `RUSTSEC-`) and the one CVE it aliases. Nothing else | Every release, one streamed read of the default branch | CC-BY 4.0; the map is a derived work | An advisory that names two or more CVEs, or whose copies disagree, is omitted; withdrawn advisories are omitted; a failed read publishes the release without the map |
| `cards`: advisory cards | Written and reviewed by hand in this repository (`cards/`) | The card as written, each fact citing its public sources | Every release that has cards | The cards are this project's own text; the cited sources keep their terms | Schema and size checks; a card is never dropped or changed without a new revision; cards in review are never published (see "Advisory cards") |
| `aliases`: product names | Derived from the CVE List records and NVD products | CNA vendor and product names mapped to a canonical CPE product | Every release; the version only grows | Derived from the sources above | Learned entries need repeated agreeing evidence from more than one authority; curated entries win (see "Alias dictionary") |

Guards in common:

- **Size floor.** Each side stream has an absolute minimum and maximum record
  count. A response under the floor is treated as a truncated or emptied
  source and is not published.
- **Shrink guard.** A side stream under 90 percent of the previous release's
  record count is refused, and so is a data date older than the previous
  release's. For the corpus, the removal guard above applies.
- **Carry forward on failure.** A refused or unreadable side source never
  fails the build: the previous release's verified copy is carried forward
  with its older data date and its old fetch time, so a platform can see how
  old it is. If there is no previous copy the stream is left out.
- **Per source, for `exploits`.** The floor, cap and 90 percent shrink guard
  apply to each of its four sources separately: a refused or unreadable source
  keeps its previous entries (with their old `last_seen` date) while the others
  are refreshed. Each source is read with a conditional request (the ETag or
  Last-Modified of the last accepted answer, kept in the signed
  `exploits-state.dsse.json`), so an unchanged source costs a 304. Hosts:
  `raw.githubusercontent.com` (Metasploit, nuclei-templates, PoC-in-GitHub)
  and `gitlab.com` (Exploit-DB), each source limited to its own host,
  redirects included. Pins of repositories come from `api.github.com`, at most
  150 repositories a build (new ones first, the rest in turn, newest CVE first): facts and file
  names only, never a file's content, and no redirect is followed.
- **Not collected.** OSV package ecosystems are not collected yet (they need
  package products in the record format).

Details of how the corpus sources are read and merged:

| Source | What it gives | How it is read |
|---|---|---|
| NVD CVE API 2.0 | CVE records, CPE configurations (ranges with source `nvd`), scores | CVEs modified since the previous build, in windows of at most 120 days; at most every two hours (`--nvd-min-interval`), a build in between keeps the NVD cursor |
| CVE List (CVE JSON 5.x, `CVEProject/cvelistV5`) | the CNA's record: state (published or rejected), description, dates, CNA score (CVSS 4.0, 3.1, 3.0), CWEs, affected products and versions (ranges with source `cve5`) | the hourly release delta archives that cover the window since the previous build (each checked against its published SHA-256), and the records changed by commits for the part they do not cover (each checked against its git blob id); the first build, or a window neither covers within the incremental limits, reads the daily baseline archive (checked against its published SHA-256) and the changes since |

Merge precedence (`internal/collect/merge.go`):

| Field | Winner |
|---|---|
| state | rejected when either source says so; a CVE List record published again restores the CVE |
| description, published date | the CVE List (the CNA's own text); NVD's copy when the CVE List record was not read in that build |
| modified | the later of the two |
| score, severity, CWEs | NVD when it has them; the CNA's only fill a CVE NVD has none for |
| affected ranges | NVD's CPE configurations whenever NVD has any for the CVE; the CNA's affected data only for a CVE without them |

A CVE's ranges come from one source, never a mix. CNA affected data becomes
ranges only where it is comparable: an `affected` statement with a CPE, or a
vendor and product name (written in the CPE naming convention, legal-form
words such as "Inc." or "Corporation" and parenthesised qualifiers dropped;
see the alias dictionary below), and a
version, `lessThan` or `lessThanOrEqual` bound of type semver, custom or
none. Statements with status changes, other version orderings (git, rpm,
maven, ...), commit hashes, packages (`packageName`) and placeholder names
are dropped, never widened to "all versions". So is a range with no bound
(`0` or `*` up to `*`), and an open-ended range (`lessThan: "*"`) in an item
that also states unaffected versions inside it (backported fixes), since the
bundle cannot carry that subtraction. The default status never becomes a
range.

Beyond what becomes ranges, each CVE List record keeps, cleaned and capped,
its references, the CNA's complete affected list (vendor, product, package
name and collection URL, CPEs, platforms, default status, every version
statement with its type, bounds and status changes) and its ADP containers
(score, CWEs, affected items with CPEs, SSVC decision points), in
`cve5.Record` (`References`, `Affected`, `ADP`). They are not yet carried:
the record format is decoded strictly by platforms, so new fields (references,
package products, advisory aliases) come with the next record format
version. CISA KEV and EPSS are not part of the record format: they travel as
a signed side manifest (see "KEV and EPSS side manifest"). OSV (package ecosystems) needs package (purl) products and ecosystem
version schemes in that format and is not collected yet.

Terms and attribution: `NOTICE`.

## Alias dictionary

Most new CVE records carry no CPE: they name the product only by the CNA's
vendor and product strings, which often differ from the CPE names platforms
see ("Google Inc." / "Chrome", "Linux" / "Linux" for the kernel). The alias
dictionary (`internal/alias`, OpenCTEM RFC-066 §5.6) maps those names to
the canonical CPE product:

| Basis | Rule |
|---|---|
| `curated` | a reviewed entry in `internal/alias/curated.tsv`; never overridden |
| `learned` | the name and one CPE product appear for the same affected item (its own CPEs, the ADP's CPEs for it, or the only NVD product of a CVE with one unnamed CNA product) in at least 3 CVEs, with at least 90% agreement, and the evidence is corroborated (see below) |
| `part` | the same vendor:product is a known CPE product under another part (operating system, hardware) |
| `variant` | the product name without the vendor's name in front ("Microsoft Edge") or without a generic trailing word ("NX-OS Software") is a known CPE product of the same (or mapped) vendor |
| `vendor` | the CNA vendor maps to a CPE vendor (curated, or learned from at least 5 CVEs at 90% with corroborated evidence) and vendor:product is a known CPE product |

Each piece of learned evidence records its source: the CNA that wrote both
the name and the CPE (by its organisation id), the ADP that stated the CPE,
or NVD. A learned mapping is corroborated when NVD or an ADP stated the CPE
for at least one of its records, or when at least two different CNAs did.
A mapping that has the support but no corroboration is held: it is not
applied, and the stats list it (`held`, `top_held` with its sources) so it
can be reviewed and, if right, added to `curated.tsv`. One CVE authority
alone therefore cannot repoint a name that other records use.

Every build learns from the CVE List records it reads (kept per CVE in
`aliases-state.jsonl.gz`, so a record read again replaces its evidence),
rewrites the CVE List ranges of a mapped name to the canonical product, and
publishes the entries with a version that grows whenever they change. A name
nothing resolves keeps its name-derived product (the CVE is published, and
matches once a later dictionary resolves it) and is listed in the stats.
Coverage, in the stats and the build log, is the share of published CVE List
records that name a CPE product or a resolved name, or name no product at
all (placeholders such as "n/a", or only a package name): the target is 95%.
The stats also count, among the unresolved, the CVEs whose vendor no CPE
product uses at all (`new_vendor`: no CPE identity exists to resolve to).

Measured on a full first build (2026-10-18: 391,285 published CVE List
records, NVD and the CVE List baseline): 7,520 entries; coverage 90.7%
(96.3% counting `new_vendor`); 17,001 CVEs that name their product only by
CNA strings resolve to a CPE product through an entry. For CVEs of 2026
alone: 74,906 published, 12,004 resolve through an entry, coverage 79.1%
(91.9% counting `new_vendor`). The most frequent unresolved names are
combined product lists and products no CPE names yet; they are the input for
curated entries.

The inputs are public advisory text: names are sanitised and normalised,
malformed CPE values dropped, every learned mapping needs repeated agreeing
evidence, curated entries win, no learned entry is made for a name that is
itself a known CPE product (only a curated entry can repoint one), and the
dictionary is signed with the bundle keys and bound to the release sequence.
Each entry carries its basis: a platform lets only `curated` entries fold a
product that has data of its own and holds the rest for review.

## Verifying a bundle yourself

```sh
go build -o vulnfeed ./cmd/vulnfeed
gh release download --repo openctemio/vulnfeed-bundles --dir bundle
./vulnfeed verify --dir bundle --root-key-id "$(cat keys/root-keyid.txt)"
```

Bundles are reproducible from the public sources: rebuilding from the same
previous release and source data gives byte-identical record files.

## Building locally

```sh
go test ./...
go build -o vulnfeed ./cmd/vulnfeed
./vulnfeed build --out out --trial-since 24h     # a trial: CVEs modified in the last day
```

`GITHUB_TOKEN` (any token, no scopes needed) raises the GitHub API rate
limit for the CVE List; `--cve-list=false` builds from NVD alone.

A key is needed only to sign; see `keys/README.md`.

## Security

See [SECURITY.md](SECURITY.md) for the trust model (offline root, key sets,
rollback and freeze protection) and how to report a problem.

## Licence

Apache-2.0 (the code). The data keeps its sources' terms; see `NOTICE`.

## KEV and EPSS side manifest

What: an optional signed side manifest with these streams (`ssvc` and `exploits` are described below, `cards` in "Advisory cards"): the CISA Known
Exploited Vulnerabilities catalog (`kev`, full list every release, about
1.5 thousand rows) and the FIRST EPSS scores (`epss`, full file, about 400
thousand rows). The corpus format stays v1, so a platform that does not know
the manifest ignores the files. A platform that does know it imports the
streams and uses its own direct fetch only as a fallback.

Sources: `www.cisa.gov` (the catalog JSON; if its firewall refuses the
runner, the cisagov mirror on GitHub) and `epss.empiricalsecurity.com` (the
daily gzipped CSV). Only these hosts are fetched and followed. EPSS is read
once a day: a build whose previous release already holds scores from the
last 20 hours carries them forward.

Files, next to the release:

- `intel.manifest.dsse.json`: DSSE envelope, same online key and key set,
  payload type `application/vnd.openctem.vulnfeed.intel+json`. Payload:
  `{"schema":"openctem.vulnfeed.intel/v1","sequence":N,"created_at":...,"expires_at":...,"streams":[{"name":"kev","as_of":...,"fetched_at":...,"version":"2026.10.24","attribution":"...","file":{"name":"intel-kev.jsonl.gz","sha256":...,"size":...,"records":...}}]}`.
  `sequence` is the release sequence; validity is the bundle's (7 days).
  `as_of` is the data date of the stream: KEV's `dateReleased`, EPSS's
  `score_date`. A platform applies a stream only when `as_of` is newer than
  the date it holds, and skips a stream name it does not know. `fetched_at`
  is when the collector last read the source successfully (the build time of a
  fresh stream; a carried-forward stream keeps its earlier value), so a
  platform can tell a current stream whose publisher has not changed it from a
  stream that stopped updating.
- `intel-kev.jsonl.gz`: gzip JSON Lines sorted by `cve`:
  `{"cve":"CVE-2021-44228","vendor":...,"product":...,"name":...,"description":...,"date_added":"2021-12-10","due_date":"2021-12-24","ransomware":"Known","notes":...,"cwes":["CWE-20"]}`.
- `intel-epss.jsonl.gz`: gzip JSON Lines sorted by `cve`:
  `{"cve":"CVE-2021-44228","epss":0.94358,"percentile":0.99978}` (both
  fractions between 0 and 1, as FIRST publishes them).
- `intel-ssvc.jsonl.gz`: gzip JSON Lines sorted by `cve`, one entry per CVE
  whose CVE List record carries SSVC decision points in the **CISA ADP**
  container (CISA Vulnrichment; another ADP's SSVC is ignored):
  `{"cve":"CVE-2024-3094","exploitation":"active","automatable":"yes","technical_impact":"total","updated":"2024-05-02T10:00:00Z"}`.
  `exploitation` is `none`, `poc` or `active` (an entry with any other value is
  left out); `automatable` (`yes`/`no`) and `technical_impact`
  (`partial`/`total`) are left out when CISA's value is not one of those;
  `updated` is the ADP container's `dateUpdated`, and the stream's `as_of` is
  the newest of them. The stream is kept as state: a build starts from the
  previous release's stream and applies the CVE List records it reads (a record
  whose CISA value is gone or rejected leaves the stream). The first release
  with the stream, or one whose previous stream does not verify, reads the CVE
  List baseline to fill it. Fewer than 5,000 entries is refused as truncated,
  more than 400,000 is refused. Attribution: "CISA Vulnrichment".
- `intel-exploits.jsonl.gz`: gzip JSON Lines sorted by `cve`, `source`, `ref`,
  one entry per piece of public exploit evidence for a CVE:
  `{"cve":"CVE-2017-0144","source":"metasploit","tier":"weaponised","ref":"exploit/windows/smb/ms17_010_eternalblue","url":"https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/windows/smb/ms17_010_eternalblue.rb","kind":"exploit","rank":"great","published":"2017-03-14","first_seen":"2026-12-08","last_seen":"2026-12-08"}`.
  Facts and links only: there is no field for a title, a description or any
  exploit code, and the collector decodes the lines strictly, so a line with any
  other field is refused. `source` is `metasploit`, `nuclei`, `exploitdb` or
  `pocgithub`; `tier` is `weaponised` (a Metasploit exploit module),
  `poc_public` (a Metasploit auxiliary module, a nuclei template, a verified
  Exploit-DB entry) or `poc_claimed` (an unverified Exploit-DB entry, a
  PoC-in-GitHub repository: low weight, not reviewed); the tier always follows
  from the source and its facts, and readers check that. `ref` is the
  source's own id (module full name, template path, Exploit-DB id,
  `owner/repository`) and `url` is built from it, never taken from the
  source. Optional facts: `kind` (Metasploit module type, nuclei protocol
  directory, Exploit-DB type), `platform` (Exploit-DB), `rank` (Metasploit),
  `verified` (Exploit-DB), `published` (the source's own date). `first_seen`
  and `last_seen` are the UTC dates the collector first and last read the
  entry from its source, so a platform can tell new evidence (and how current
  each source is) without the state file. A `pocgithub` entry the collector has
  read also has `commit` (the commit its link opens, `.../tree/<commit>`),
  `tree_sha256` (SHA-256 of that commit's sorted file listing), `pinned` (the
  date that commit was first seen) and `vetted`:
  `{"cve":"CVE-2024-3094","source":"pocgithub","tier":"poc_claimed","ref":"owner/repository","url":"https://github.com/owner/repository/tree/<commit>","commit":"<40 hex>","tree_sha256":"<64 hex>","pinned":"2026-12-22","vetted":true,"first_seen":"2026-12-08","last_seen":"2026-12-29"}`.
  `vetted` is true when every automatic check passes: the repository is at
  least 30 days old with at least 5 stars, its commit has not changed for 7
  days, its listing is complete and holds no program, installer, archive,
  macro document or submodule, and it is not on the reviewed list
  `internal/exploits/denylist.txt`. A new commit is a new pin and is unvetted
  again. Vetted does not mean safe to run or proven to work; an entry without
  `commit` or without `vetted` must not count as evidence. Entries from before
  these fields, and repositories not read yet, have none of them. The stream's `as_of` moves forward
  only when the entries change. About 66 thousand entries for 42 thousand
  CVEs (about 1.1 MB compressed) in December 2026.

Guarantees:

- Every record is validated before signing (id shape, ranges, no duplicate,
  size caps). A KEV catalog under 500 entries, an EPSS file under 100,000
  rows or an SSVC stream under 5,000 entries is refused as truncated; each
  `exploits` source has its own floor (see "Sources").
- A snapshot under 90 % of the previous release's record count is refused,
  and so is a data date older than the previous release's.
- A refused or unreadable source is not published: the previous release's
  verified copy is carried forward with its older `as_of` (a platform sees the
  age and may fall back to a direct fetch). A failure never fails the build.
- `vulnfeed verify` checks the signature, the sequence, the digests and every
  record of every stream it knows (an unknown stream is reported and skipped).
- Attribution of both sources is in `NOTICE`, in the release notes and in the
  signed `attribution` of each stream. `vulnfeed build --intel=false` leaves the
  streams out; `--exploits=false` leaves out only the exploit evidence.

## Advisory cards

What: a hand-written, reviewed, product-level statement about a
vulnerability, published as the `cards` stream of the side manifest above.
A card can exist before a CVE record or a CPE does, and groups the CVE ids of
one story (one alert per organization and card on the platform).

A card holds: an id (`OCA-YYYY-NNNN`), a revision, a title and nicknames,
the affected products by catalog key (`part:vendor:product`), the affected
and fixed versions per branch (or `not_published`), the configuration each
vulnerability needs (a closed list: `http2_enabled`, `http3_enabled`,
`mail_proxy_auth_http`, `resolver_runtime_dns`, `kernel_sctp_reachable`,
`other` with a note), the exploitation status (`none`, `poc_public`,
`weaponised`, `exploited_itw`, `vendor_confirmed_exploited`), links to public
proof-of-concept write-ups (metadata only: nothing is downloaded or stored),
workarounds and what each one blocks, detection ideas, the sources, the
review record and a revision history. Every fact cites at least one source.
Schema: `openctem.advisory-card/v1` (`internal/card`); the format grows only
by optional fields while the contract stays v1.

How a card is published:

1. Write `cards/OCA-YYYY-NNNN.json` with `review.state` `in_review` and open a
   pull request. The "Advisory cards" check runs
   `vulnfeed cards check --base <base branch cards> cards`.
2. Fast lane: when every fact cites a vendor, CNA or CERT source, the card may
   ship as `reported` (no reviewer fields). Platforms show it as "reported,
   not yet reviewed" and use it for alerts only: no findings, no score from
   its exploitation status, no grouping of the CVE alerts and no automatic
   scan.
3. A reviewer checks every fact against its cited source, then sets
   `review.state` to `reviewed` with `reviewed_by`, `reviewed_at` and `mode`:
   `two_person` (reviewer is not the author) or `single_review` (the author
   reviewed it; allowed, and visible as such on every platform). The reviewer
   must be listed in `cards/REVIEWERS`; the builder and the check refuse any
   other handle. `cards/` (the cards and the allowlist) is code-owned
   (`.github/CODEOWNERS`).
4. `vulnfeed build --cards cards` publishes the reported, reviewed and
   withdrawn cards in the next release. Cards in review are never published.
5. A correction is a new revision with a history note. A card is never
   deleted: it is withdrawn (a new revision with `withdrawn_reason`), and a
   platform closes its alerts with that reason.

Checks before signing (`internal/card`):

- strict JSON, at most 64 KiB per card and 2,000 cards;
- ids, vulnerability ids (CVE, GHSA), product keys and versions by pattern;
- display text without control, bidirectional, zero-width, line or
  paragraph separator characters, without markup brackets and without links
  (`://`, `www.`), within per-field caps; links only in `url` fields, absolute
  https without credentials;
- no date later than the build time plus one hour (a mistyped year would
  otherwise date the stream in the future, and platforms refuse a manifest
  with a stream dated more than 48 hours ahead); the stream's data date is
  capped at the build time, `vulnfeed verify` applies the platform's 48-hour
  rule, and a previous stream dated in the future is never carried forward;
- affected products and ranges need a vendor, CNA or CERT source, or two
  publishers; `exploited_itw` and `vendor_confirmed_exploited` likewise;
  `poc_public` and `weaponised` need at least one link;
- a build (against the previous release) and the pull request check
  (against the base branch) refuse a card set that drops a published card,
  rolls a revision back, or changes or withdraws a card without a new
  revision: at an equal revision the card must be byte-identical (canonical
  JSON), and a new revision moves `updated_at` forward and records it as the
  last history entry; the previous release's cards are then carried forward.

Planned: a card whose every fact comes from structured, signed or
authoritative machine-readable vendor data (CSAF, OSV or GHSA records with
explicit ranges) may be published as reviewed by rule, recorded as such and
never as a person. Facts taken from free text keep needing a person's
review.

## Vulnerability id alias map

What: an optional signed map from an advisory id (a GHSA id, or an OSV
ecosystem id: `PYSEC-`, `GO-`, `RUSTSEC-`, `GSD-`, `OSV-`) to the single CVE it
aliases. A platform uses it to key a report that only knows a GHSA- or
OSV id on the CVE, so two tools reporting the same flaw share one canonical
id. It is used only to choose a finding's canonical id.

Source: the GitHub Advisory Database (`advisories/github-reviewed/` of
github/advisory-database, CC-BY 4.0, see `NOTICE`), read as one streamed
archive of the default branch. If the read fails the release is published
without the map (the log says why); a platform treats the map as optional.

Files, next to the release:

- `vulnids.manifest.dsse.json`: DSSE envelope, same online key and key set as
  the alias dictionary manifest, payload type
  `application/vnd.openctem.vulnfeed.vulnids+json`. Payload:
  `{"schema":"openctem.vulnfeed.vulnids/v1","sequence":N,"version":V,"created_at":...,"expires_at":...,"files":[{"name":"vulnids.jsonl.gz","sha256":...,"size":...,"records":...}],"stats":{"advisories":N,"published":N,"over_broad":N,"no_cve":N}}`.
  `sequence` is the release sequence (a platform accepts the map only for the
  release its verified pointer names); `version` only grows and changes only
  when the entries change; validity is the bundle's (7 days).
- `vulnids.jsonl.gz`: gzip JSON Lines, at most 2,000,000 records and 32 MiB
  compressed, sorted by `id`, no duplicate id:
  `{"id":"GHSA-8gq3-9chp-cf2j","cve":"CVE-2024-1234","source":"ghsa"}`.
  `source` is `ghsa` or `osv`.

Guarantees:

- One CVE per id. An advisory whose `aliases` name two or more different CVEs
  is over-broad and omitted (`stats.over_broad`), as is one whose copies in
  the source disagree; one with no CVE alias is omitted (`stats.no_cve`).
  Only `aliases` count, never `related` or `upstream`.
- Withdrawn advisories are omitted. Malicious-package ids (`MAL-`) are
  skipped: they have no CVE meaning. Distro advisory ids (DSA, RHSA, USN,
  ALAS, SUSE ...) are never ids.
- GHSA ids are normalised to the upper-case prefix and lower-case body; CVE ids
  are upper-case.
- The same input gives a byte-identical entries file (fixed gzip header, sorted
  records), hence the same SHA-256.
- `vulnfeed verify` checks the signature, the sequence, the file digest, size
  and record count, and every entry.
