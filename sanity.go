package geoip

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/ConnorsApps/nftables-geoip-go/country"
	"github.com/ConnorsApps/nftables-geoip-go/nftables"
)

// regressionThreshold is the fraction of the previously-installed entry count a new
// generation must reach. It self-calibrates to whatever a given deployment's normal size
// is, so unlike an absolute floor it works for both small and large trusted sets.
const regressionThreshold = 0.90

// runSanityChecks verifies the generated data is plausible before replacing live files.
//
// It deliberately avoids absolute floor counts (e.g. "at least 50k entries"), which bake
// in an assumption about deployment scale and would reject a legitimately small trusted
// set. Instead it relies on two self-scaling checks — the regression guard against the
// last good install, and trusted-country presence — plus a total-failure guard on the
// datacenter fetch.
// cidrSetCount is the number of elements a cidrset.Set would render, per address
// family. Counts are post-merge, matching what generateSetFile actually writes.
type cidrSetCount struct{ v4, v6 int }

func runSanityChecks(
	destDir string,
	datacenterByProvider map[string]int,
	cidrSetCounts map[string]cidrSetCount,
	v4InterestingCount, v6InterestingCount int,
	trustedAlpha2 map[string]bool,
	v4Blocks, v6Blocks []country.Block,
) error {
	// Per-provider total-failure guard: every configured provider must individually
	// yield at least one CIDR, so one dark feed can't be masked by the others'
	// contributions to an aggregate count (which would let installing silently wipe
	// that provider's coverage).
	for provider, count := range datacenterByProvider {
		if count == 0 {
			return fmt.Errorf("datacenter provider %s returned 0 CIDRs (total fetch failure for this provider?)", provider)
		}
	}

	// Empty-set guard. An allow-set does not fail safe when it empties: a rule shaped
	// like `ip saddr != @cloudflare4 drop` matches *everything* once the set has no
	// elements, so a dark feed would take the protected service offline rather than
	// merely lose an exemption. Refuse the whole sync instead, which leaves the last
	// known-good file installed.
	for name, c := range cidrSetCounts {
		if c.v4+c.v6 == 0 {
			return fmt.Errorf("cidr set %s returned 0 CIDRs (total fetch failure for this source?)", name)
		}
		// Per-family regression: a source that still publishes IPv4 but has silently
		// stopped publishing IPv6 would pass the total check above while emptying the
		// v6 set. No percentage threshold here — these lists are tens of entries, where
		// a legitimate edit is a large fraction of the whole.
		for _, f := range []struct {
			family string
			count  int
		}{{"ipv4", c.v4}, {"ipv6", c.v6}} {
			path := filepath.Join(destDir, name+"-"+f.family+".nft")
			existing, err := nftables.CountSetElements(path)
			if err != nil {
				return fmt.Errorf("count existing elements in %s: %w", path, err)
			}
			if existing > 0 && f.count == 0 {
				return fmt.Errorf("cidr set %s: %s went from %d elements to 0 - partial feed?", name, f.family, existing)
			}
		}
	}

	// Regression guard: new count must be >= 90% of existing deployed count.
	for _, name := range []string{"geoip-ipv4-interesting.nft", "geoip-ipv6-interesting.nft"} {
		existingPath := filepath.Join(destDir, name)
		existing, err := nftables.CountMapEntries(existingPath)
		if err != nil {
			return fmt.Errorf("count existing entries in %s: %w", name, err)
		}
		if existing == 0 {
			continue // first run, no baseline
		}
		var newCount int
		if strings.Contains(name, "ipv4") {
			newCount = v4InterestingCount
		} else {
			newCount = v6InterestingCount
		}
		threshold := int(float64(existing) * regressionThreshold)
		if newCount < threshold {
			return fmt.Errorf("%s: new entry count %d < 90%% of existing %d (%d) - partial download?",
				name, newCount, existing, threshold)
		}
	}

	// All trusted countries must appear in the interesting maps. This also implies the
	// interesting counts are non-zero for a non-empty trusted set, so no separate floor
	// check is needed.
	presentV4 := make(map[string]bool)
	for _, b := range v4Blocks {
		if trustedAlpha2[b.Alpha2] {
			presentV4[b.Alpha2] = true
		}
	}
	presentV6 := make(map[string]bool)
	for _, b := range v6Blocks {
		if trustedAlpha2[b.Alpha2] {
			presentV6[b.Alpha2] = true
		}
	}

	for alpha2 := range trustedAlpha2 {
		if !presentV4[alpha2] {
			return fmt.Errorf("trusted country %s missing from IPv4 interesting map", alpha2)
		}
		if !presentV6[alpha2] {
			return fmt.Errorf("trusted country %s missing from IPv6 interesting map", alpha2)
		}
	}

	return nil
}
