package alias

import (
	"fmt"
	"reflect"
	"testing"
)

func pairFrom(id, name, cpe, src string) Obs {
	return Obs{ID: id, Names: []string{name}, Pairs: [][2]string{{name, cpe}}, Src: []string{src}}
}

func TestObserveRecordsSources(t *testing.T) {
	o := Observe("CVE-2026-0101",
		[]Item{
			{Vendor: "Acme", Product: "Widget", CPEs: []string{"a:acme_inc:widget"}, Org: "cna-1"},
			{Vendor: "Beta", Product: "Gizmo", Org: "cna-1"},
		},
		[]Item{{Vendor: "beta", Product: "gizmo", CPEs: []string{"a:beta_corp:gizmo"}, Org: "adp-z"},
			{Vendor: "beta", Product: "gizmo", CPEs: []string{"a:beta_corp:gizmo"}, Org: "adp-a"}},
		nil)
	want := [][2]string{{"a:acme:widget", "a:acme_inc:widget"}, {"a:beta:gizmo", "a:beta_corp:gizmo"}}
	if !reflect.DeepEqual(o.Pairs, want) || !reflect.DeepEqual(o.Src, []string{"cna:cna-1", "adp:adp-a"}) {
		t.Errorf("pairs %v src %v", o.Pairs, o.Src)
	}
	o = Observe("CVE-2026-0102", []Item{{Vendor: "Linux", Product: "Linux", Org: "cna-2"}}, nil, []string{"o:linux:linux_kernel"})
	if !reflect.DeepEqual(o.Src, []string{SourceNVD}) {
		t.Errorf("src %v", o.Src)
	}
}

// A single CVE authority publishes many records pairing a product name
// other records use with an unrelated popular CPE product. The name is not
// repointed: the mapping is held and listed for review, and no entry is
// published for it.
func TestSingleCNACannotRepointAName(t *testing.T) {
	var obs []Obs
	for i := 0; i < 50; i++ {
		obs = append(obs, pairFrom(fmt.Sprintf("CVE-%d", i), "a:acme:widget", "a:apache:http_server", "cna:other-org"))
	}
	// Other CNAs name the real product without a CPE.
	obs = append(obs, Obs{ID: "CVE-victim-1", Names: []string{"a:acme:widget"}}, Obs{ID: "CVE-victim-2", Names: []string{"a:acme:widget"}})
	s := state(obs...)
	d, err := Build(s, []string{"a:apache:http_server"})
	if err != nil {
		t.Fatal(err)
	}
	if got, _, ok := d.Resolve("a:acme:widget"); ok {
		t.Fatalf("a single CNA repointed the name to %s", got)
	}
	entries := d.Entries(s)
	for _, e := range entries {
		if e.Value == "a:acme:widget" {
			t.Errorf("entry published: %+v", e)
		}
	}
	st := d.Coverage(s, len(entries))
	// Both the product name and the vendor mapping it implies are held.
	want := []Held{
		{Kind: "cpe", Value: "a:acme:widget", Target: "a:apache:http_server", Support: 50, Sources: []string{"cna:other-org"}},
		{Kind: "vendor", Value: "acme", Target: "apache", Support: 50, Sources: []string{"cna:other-org"}},
	}
	if st.Held != 2 || !reflect.DeepEqual(st.TopHeld, want) {
		t.Errorf("held %d %+v", st.Held, st.TopHeld)
	}
	if _, _, ok := d.Resolve("a:acme:http_server"); ok {
		t.Error("the vendor mapping was applied")
	}
}

// Two distinct CNAs, or one CNA plus NVD or an ADP, corroborate.
func TestIndependentSourcesCorroborate(t *testing.T) {
	cases := map[string][]string{
		"two CNAs":  {"cna:a", "cna:a", "cna:b"},
		"CNA + NVD": {"cna:a", "cna:a", SourceNVD},
		"CNA + ADP": {"cna:a", "cna:a", "adp:cisa"},
		"NVD only":  {SourceNVD, SourceNVD, SourceNVD},
	}
	for name, srcs := range cases {
		var obs []Obs
		for i, src := range srcs {
			obs = append(obs, pairFrom(fmt.Sprintf("CVE-%d", i), "a:goog:chrome", "a:google:chrome", src))
		}
		d, err := Build(state(obs...), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, b, ok := d.Resolve("a:goog:chrome"); !ok || got != "a:google:chrome" || b != BasisLearned {
			t.Errorf("%s: got %s %s %v", name, got, b, ok)
		}
	}
	// A CNA with no organisation id is not an independent source.
	var obs []Obs
	for i, src := range []string{"cna:a", "cna:", "cna:"} {
		obs = append(obs, pairFrom(fmt.Sprintf("CVE-%d", i), "a:goog:chrome", "a:google:chrome", src))
	}
	d, _ := Build(state(obs...), nil)
	if _, _, ok := d.Resolve("a:goog:chrome"); ok {
		t.Error("an unknown CNA counted as a second source")
	}
}

func TestVendorMappingFromOneCNAIsHeld(t *testing.T) {
	var obs []Obs
	for i := 0; i < 5; i++ {
		obs = append(obs, pairFrom(fmt.Sprintf("CVE-%d", i), fmt.Sprintf("a:msft:p%d", i), fmt.Sprintf("a:microsoft:p%d", i), "cna:one"))
	}
	obs = append(obs, Obs{ID: "CVE-x", Names: []string{"a:msft:edge"}})
	s := state(obs...)
	d, err := Build(s, []string{"a:microsoft:edge"})
	if err != nil {
		t.Fatal(err)
	}
	if got, _, ok := d.Resolve("a:msft:edge"); ok {
		t.Errorf("vendor mapping from one CNA applied: %s", got)
	}
	found := false
	for _, h := range d.Coverage(s, 0).TopHeld {
		if h.Kind == "vendor" && h.Value == "msft" && h.Target == "microsoft" {
			found = true
		}
	}
	if !found {
		t.Errorf("vendor mapping not listed as held: %+v", d.Coverage(s, 0).TopHeld)
	}
}

// A state written before sources were recorded counts as one source: its
// learned names are held until a baseline read records the sources.
func TestLegacyStateIsHeld(t *testing.T) {
	var obs []Obs
	for i := 0; i < 3; i++ {
		obs = append(obs, Obs{ID: fmt.Sprintf("CVE-%d", i), Names: []string{"a:goog:chrome"}, Pairs: [][2]string{{"a:goog:chrome", "a:google:chrome"}}})
	}
	s := state(obs...)
	if !NeedsSources(s) {
		t.Error("legacy state not detected")
	}
	d, _ := Build(s, nil)
	if _, _, ok := d.Resolve("a:goog:chrome"); ok {
		t.Error("legacy pairs corroborated a mapping")
	}
	if NeedsSources(state(pairFrom("CVE-9", "a:x:y", "a:x_inc:y", SourceNVD), Obs{ID: "CVE-10", Names: []string{"a:z:z"}})) {
		t.Error("current state reported as legacy")
	}
}

// A curated entry decides a name: it is never listed as held.
func TestCuratedNameNotHeld(t *testing.T) {
	var obs []Obs
	for i := 0; i < 5; i++ {
		obs = append(obs, pairFrom(fmt.Sprintf("CVE-%d", i), "a:nginx:nginx", "a:evil:nginx", "cna:one"))
	}
	s := state(obs...)
	d, _ := Build(s, nil)
	if got, b, _ := d.Resolve("a:nginx:nginx"); got != "a:f5:nginx" || b != BasisCurated {
		t.Errorf("got %s %s", got, b)
	}
	for _, h := range d.Coverage(s, 0).TopHeld {
		if h.Value == "a:nginx:nginx" {
			t.Errorf("curated name listed as held: %+v", h)
		}
	}
}

func TestValidSource(t *testing.T) {
	for _, s := range []string{"nvd", "cna:00000000-0000-4000-8000-000000000000", "adp:cisa", "cna:"} {
		if !ValidSource(s) {
			t.Errorf("%q refused", s)
		}
	}
	for _, s := range []string{"", "legacy", "x:y", "cna:\x00", "nvd2", "cna:" + string(make([]byte, 90))} {
		if ValidSource(s) {
			t.Errorf("%q accepted", s)
		}
	}
}
