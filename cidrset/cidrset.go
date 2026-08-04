// Package cidrset fetches published CIDR lists and renders them as plain nftables
// sets — matched by membership, as in `ip saddr @cloudflare4`, rather than by mark.
//
// Kept separate from package datacenter on purpose. A datacenter range is fetched in
// order to be *marked*, so that a later rule can drop it; a set here is normally the
// opposite, an allow-list that the consuming rule accepts or exempts on. Folding a CDN
// into datacenter would hand it the blocked-datacenter mark (0xdead) and invert its
// meaning.
package cidrset

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"time"
)

// SpanHook starts a named span and returns an end function; see geoip.SpanHook.
type SpanHook = func(ctx context.Context, name string) (context.Context, func(error))

func callSpan(ctx context.Context, h SpanHook, name string) (context.Context, func(error)) {
	if h == nil {
		return ctx, func(error) {}
	}
	return h(ctx, name)
}

// sourceTimeout bounds each individual source fetch so one hung endpoint cannot stall
// the whole sync.
const sourceTimeout = 30 * time.Second

// Source fetches the IPv4 and IPv6 CIDR ranges published by one network operator.
// Implement this to add a custom set.
type Source interface {
	// Name identifies the source in logs and errors, and is the stem of everything it
	// generates: source "cloudflare" renders cloudflare-ipv4.nft holding set
	// `cloudflare4`, and cloudflare-ipv6.nft holding `cloudflare6`. It must therefore
	// be a valid nft identifier — lower-case letters and digits, no punctuation.
	Name() string
	// Fetch returns the source's IPv4 and IPv6 prefixes using the given client.
	Fetch(ctx context.Context, client *http.Client) (v4, v6 []netip.Prefix, err error)
}

// Set is one source's fetched ranges, ready to render.
type Set struct {
	Name string
	V4   []netip.Prefix
	V6   []netip.Prefix
}

// Fetch fetches every source and returns one Set each, prefixes sorted and
// de-duplicated. Each source is bounded by an individual timeout.
//
// Per-source failures are returned rather than fatal, and a failed source contributes
// no Set at all — deliberately, so the caller cannot mistake "the feed went dark" for
// "the feed is now empty" and render an empty set over a good one. Callers must treat
// a missing or empty set as a hard error; geoip's sanity checks do.
func Fetch(ctx context.Context, client *http.Client, sources []Source, hook SpanHook) (sets []Set, errs []error) {
	for _, s := range sources {
		sctx, cancel := context.WithTimeout(ctx, sourceTimeout)
		sctx, end := callSpan(sctx, hook, "cidrset."+s.Name())
		v4, v6, err := s.Fetch(sctx, client)
		end(err)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.Name(), err))
			continue
		}
		sets = append(sets, Set{Name: s.Name(), V4: Aggregate(v4), V6: Aggregate(v6)})
	}
	return sets, errs
}

// Aggregate sorts prefixes and drops any that duplicate, or are fully covered by, an
// earlier one. Same rule as datacenter.AggregateBlocks: sorted by address then prefix
// length, first wins.
func Aggregate(prefixes []netip.Prefix) []netip.Prefix {
	if len(prefixes) == 0 {
		return nil
	}
	sorted := make([]netip.Prefix, len(prefixes))
	copy(sorted, prefixes)
	sort.Slice(sorted, func(i, j int) bool {
		if c := sorted[i].Addr().Compare(sorted[j].Addr()); c != 0 {
			return c < 0
		}
		return sorted[i].Bits() < sorted[j].Bits()
	})

	out := []netip.Prefix{sorted[0]}
	for _, p := range sorted[1:] {
		last := out[len(out)-1]
		if last.Contains(p.Addr()) && p.Bits() >= last.Bits() {
			continue
		}
		out = append(out, p)
	}
	return out
}
