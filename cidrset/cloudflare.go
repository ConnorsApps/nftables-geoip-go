package cidrset

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"

	"github.com/ConnorsApps/nftables-geoip-go/internal/fetch"
)

const cloudflareIPsURL = "https://api.cloudflare.com/client/v4/ips"

// Cloudflare fetches the ranges Cloudflare's reverse proxy connects to origins from,
// published unauthenticated at api.cloudflare.com/client/v4/ips.
//
// Membership proves a request came off Cloudflare's network. It does not prove the
// request came through any particular zone — anyone can put their own Cloudflare zone
// in front of a reachable origin and arrive from these same addresses — so a rule that
// accepts on this set alone authenticates nothing. Pair it with a secret your own zone
// injects if that distinction matters.
type Cloudflare struct{}

func (Cloudflare) Name() string { return "cloudflare" }

func (Cloudflare) Fetch(ctx context.Context, client *http.Client) (v4, v6 []netip.Prefix, err error) {
	body, err := fetch.Bytes(ctx, client, cloudflareIPsURL)
	if err != nil {
		return nil, nil, err
	}
	return parseCloudflareIPs(body)
}

// parseCloudflareIPs parses the /client/v4/ips response envelope.
func parseCloudflareIPs(body []byte) (v4, v6 []netip.Prefix, err error) {
	var payload struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Result struct {
			IPv4CIDRs []string `json:"ipv4_cidrs"`
			IPv6CIDRs []string `json:"ipv6_cidrs"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, nil, err
	}
	// The Cloudflare API can answer 200 with success:false, so the HTTP status alone is
	// not enough: without this check a soft error parses as a perfectly valid empty
	// range list, which is the one output that must never reach the renderer.
	if !payload.Success {
		if len(payload.Errors) > 0 {
			return nil, nil, fmt.Errorf("cloudflare API error %d: %s", payload.Errors[0].Code, payload.Errors[0].Message)
		}
		return nil, nil, fmt.Errorf("cloudflare API reported failure")
	}

	for _, cidr := range payload.Result.IPv4CIDRs {
		if pfx, err := netip.ParsePrefix(cidr); err == nil {
			v4 = append(v4, pfx.Masked())
		}
	}
	for _, cidr := range payload.Result.IPv6CIDRs {
		if pfx, err := netip.ParsePrefix(cidr); err == nil {
			v6 = append(v6, pfx.Masked())
		}
	}
	return v4, v6, nil
}
