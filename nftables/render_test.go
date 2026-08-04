package nftables

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ConnorsApps/nftables-geoip-go/country"
	"github.com/ConnorsApps/nftables-geoip-go/datacenter"
)

func readGen(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(data)
}

func trustedSet(codes ...string) map[string]bool {
	m := make(map[string]bool, len(codes))
	for _, c := range codes {
		m[c] = true
	}
	return m
}

func TestGenerateMapFile(t *testing.T) {
	dir := t.TempDir()
	blocks := []country.Block{
		{Network: netip.MustParsePrefix("10.0.0.0/8"), Alpha2: "US"},
		{Network: netip.MustParsePrefix("2.16.0.0/24"), Alpha2: "DE"},
	}

	if err := generateMapFile(dir, "geoip-ipv4.nft", "geoip4", "ipv4_addr", blocks, nil); err != nil {
		t.Fatal(err)
	}
	// mergeBlocks sorts by address, so the lower-numbered 2.16.0.0/24 block sorts
	// before 10.0.0.0/8 regardless of input order.
	want := "map geoip4 {\n" +
		"\ttype ipv4_addr : mark\n" +
		"\tflags interval\n" +
		"\telements = {\n" +
		"\t\t2.16.0.0/24 : $DE,\n" +
		"\t\t10.0.0.0/8 : $US\n" +
		"\t}\n}\n"
	if got := readGen(t, dir, "geoip-ipv4.nft"); got != want {
		t.Errorf("unfiltered map mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestGenerateMapFileFiltered(t *testing.T) {
	dir := t.TempDir()
	blocks := []country.Block{
		{Network: netip.MustParsePrefix("10.0.0.0/8"), Alpha2: "US"},
		{Network: netip.MustParsePrefix("2.16.0.0/24"), Alpha2: "DE"},
	}

	if err := generateMapFile(dir, "interesting.nft", "geoip4", "ipv4_addr", blocks, trustedSet("US")); err != nil {
		t.Fatal(err)
	}
	want := "map geoip4 {\n" +
		"\ttype ipv4_addr : mark\n" +
		"\tflags interval\n" +
		"\telements = {\n" +
		"\t\t10.0.0.0/8 : $US\n" +
		"\t}\n}\n"
	if got := readGen(t, dir, "interesting.nft"); got != want {
		t.Errorf("filtered map mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestGenerateMapFileEmpty(t *testing.T) {
	dir := t.TempDir()
	blocks := []country.Block{
		{Network: netip.MustParsePrefix("10.0.0.0/8"), Alpha2: "US"},
	}

	// Filter excludes every block, so no elements should be written. An empty
	// `elements = {}` block would be invalid nft.
	if err := generateMapFile(dir, "empty.nft", "geoip4", "ipv4_addr", blocks, trustedSet("DE")); err != nil {
		t.Fatal(err)
	}
	want := "map geoip4 {\n" +
		"\ttype ipv4_addr : mark\n" +
		"\tflags interval\n" +
		"}\n"
	if got := readGen(t, dir, "empty.nft"); got != want {
		t.Errorf("empty map mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestGenerateDatacenterMapEmpty(t *testing.T) {
	dir := t.TempDir()
	if err := generateDatacenterMap(dir, "empty.nft", "datacenter4", "ipv4_addr", nil, nil); err != nil {
		t.Fatal(err)
	}
	want := "map datacenter4 {\n" +
		"\ttype ipv4_addr : mark\n" +
		"\tflags interval\n" +
		"}\n"
	if got := readGen(t, dir, "empty.nft"); got != want {
		t.Errorf("empty map mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestGenerateDatacenterMap_UnknownProviderFallsBackToDead(t *testing.T) {
	dir := t.TempDir()
	blocks := []datacenter.Block{
		{Network: netip.MustParsePrefix("10.0.0.0/8"), Provider: "aws"},
		{Network: netip.MustParsePrefix("192.168.0.0/16"), Provider: "azure"},
	}

	// No allowed providers: everything falls back to the generic blocked mark.
	if err := generateDatacenterMap(dir, "datacenter-ipv4.nft", "datacenter4", "ipv4_addr", blocks, nil); err != nil {
		t.Fatal(err)
	}
	want := "map datacenter4 {\n" +
		"\ttype ipv4_addr : mark\n" +
		"\tflags interval\n" +
		"\telements = {\n" +
		"\t\t10.0.0.0/8 : 0xdead,\n" +
		"\t\t192.168.0.0/16 : 0xdead\n" +
		"\t}\n}\n"
	if got := readGen(t, dir, "datacenter-ipv4.nft"); got != want {
		t.Errorf("datacenter map mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestGenerateDatacenterMap_GCPAllowed(t *testing.T) {
	dir := t.TempDir()
	blocks := []datacenter.Block{
		{Network: netip.MustParsePrefix("10.0.0.0/8"), Provider: "aws"},
		{Network: netip.MustParsePrefix("34.64.0.0/10"), Provider: "gcp"},
	}

	if err := generateDatacenterMap(dir, "datacenter-ipv4.nft", "datacenter4", "ipv4_addr", blocks, map[string]bool{"gcp": true}); err != nil {
		t.Fatal(err)
	}
	want := "map datacenter4 {\n" +
		"\ttype ipv4_addr : mark\n" +
		"\tflags interval\n" +
		"\telements = {\n" +
		"\t\t10.0.0.0/8 : 0xdead,\n" +
		"\t\t34.64.0.0/10 : $GCP\n" +
		"\t}\n}\n"
	if got := readGen(t, dir, "datacenter-ipv4.nft"); got != want {
		t.Errorf("datacenter map mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestMergeDatacenterBlocks_DoesNotMergeAcrossProviders(t *testing.T) {
	// Adjacent CIDRs from different providers must not merge into one range, even
	// though they're contiguous in address space.
	blocks := []datacenter.Block{
		{Network: netip.MustParsePrefix("10.0.0.0/24"), Provider: "aws"},
		{Network: netip.MustParsePrefix("10.0.1.0/24"), Provider: "gcp"},
	}
	got := mergeDatacenterBlocks(blocks)
	if len(got) != 2 {
		t.Fatalf("got %d merged ranges, want 2 (no cross-provider merge)", len(got))
	}
}

func TestMergeDatacenterBlocks_MergesAdjacentSameProvider(t *testing.T) {
	blocks := []datacenter.Block{
		{Network: netip.MustParsePrefix("10.0.0.0/24"), Provider: "gcp"},
		{Network: netip.MustParsePrefix("10.0.1.0/24"), Provider: "gcp"},
	}
	got := mergeDatacenterBlocks(blocks)
	if len(got) != 1 {
		t.Fatalf("got %d merged ranges, want 1 (adjacent same-provider blocks merge)", len(got))
	}
	if got[0].Single() {
		t.Errorf("merged range should not report Single() once coalesced")
	}
}

func TestGenerateDefFiles(t *testing.T) {
	dir := t.TempDir()
	locs := country.Locations{
		"1": {Alpha2: "US", Numeric: 840, Continent: "americas"},
		"2": {Alpha2: "DE", Numeric: 276, Continent: "europe"},
		"3": {Alpha2: "JP", Numeric: 392, Continent: "asia"},
	}
	if err := generateDefFiles(dir, locs); err != nil {
		t.Fatal(err)
	}

	// Per-continent file contains only that continent's countries.
	if got, want := readGen(t, dir, "geoip-def-europe.nft"), "define DE = 276\n"; got != want {
		t.Errorf("europe def = %q, want %q", got, want)
	}

	all := readGen(t, dir, "geoip-def-all.nft")
	// Country defines are sorted by alpha-2.
	if !strings.HasPrefix(all, "define DE = 276\ndefine JP = 392\ndefine US = 840\n") {
		t.Errorf("geoip-def-all.nft does not start with sorted country defines:\n%q", all)
	}
	for _, want := range []string{
		"define americas = 4\n",
		"map continent_code {",
		"\t\t$US : $americas",
		"\t\t$DE : $europe,",
		"\t\t$JP : $asia,",
		"define GCP = 55810\n",
		"define AWS = 55809\n",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("geoip-def-all.nft missing %q", want)
		}
	}
}

func TestGenerateSetFile(t *testing.T) {
	dir := t.TempDir()
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("103.21.244.0/22"),
		netip.MustParsePrefix("173.245.48.0/20"),
	}
	if err := generateSetFile(dir, "cloudflare-ipv4.nft", "cloudflare4", "ipv4_addr", prefixes); err != nil {
		t.Fatalf("generateSetFile: %v", err)
	}
	got := readGen(t, dir, "cloudflare-ipv4.nft")

	for _, want := range []string{
		"set cloudflare4 {",
		"type ipv4_addr",
		"flags interval",
		"103.21.244.0/22",
		"173.245.48.0/20",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q:\n%s", want, got)
		}
	}
	// A set carries no mark, so nothing may render a map-style ` : $` value.
	if strings.Contains(got, " : $") {
		t.Errorf("set file should not contain map values:\n%s", got)
	}
}

// An empty set must still declare itself: a rule referencing a set that does not exist
// is a load-time error, so omitting the file would break the entire ruleset rather than
// just this match. It must not emit `elements = { }`, which is invalid nft syntax.
func TestGenerateSetFile_EmptyStillDeclares(t *testing.T) {
	dir := t.TempDir()
	if err := generateSetFile(dir, "cloudflare-ipv6.nft", "cloudflare6", "ipv6_addr", nil); err != nil {
		t.Fatalf("generateSetFile: %v", err)
	}
	got := readGen(t, dir, "cloudflare-ipv6.nft")
	if !strings.Contains(got, "set cloudflare6 {") {
		t.Errorf("empty set must still be declared:\n%s", got)
	}
	if strings.Contains(got, "elements") {
		t.Errorf("empty set must not emit an elements block:\n%s", got)
	}
}

// Contiguous prefixes collapse into one range element, the same reduction the country
// maps get. 10.0.0.0/24 and 10.0.1.0/24 touch, so they become a single 10.0.0.0-10.0.1.255.
func TestGenerateSetFile_MergesContiguous(t *testing.T) {
	dir := t.TempDir()
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("10.0.1.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
	}
	if err := generateSetFile(dir, "x-ipv4.nft", "x4", "ipv4_addr", prefixes); err != nil {
		t.Fatalf("generateSetFile: %v", err)
	}
	got := readGen(t, dir, "x-ipv4.nft")
	if !strings.Contains(got, "10.0.0.0-10.0.1.255") {
		t.Errorf("contiguous prefixes should merge into a range:\n%s", got)
	}
	if strings.Contains(got, "10.0.1.0/24") {
		t.Errorf("merged prefix should not also appear separately:\n%s", got)
	}
	if !strings.Contains(got, "192.0.2.0/24") {
		t.Errorf("non-adjacent prefix should stay a CIDR:\n%s", got)
	}
	if n := CountMergedPrefixes(prefixes); n != 2 {
		t.Errorf("CountMergedPrefixes = %d, want 2 (must match what was rendered)", n)
	}
}
