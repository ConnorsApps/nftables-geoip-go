package cidrset

import (
	"net/netip"
	"strings"
	"testing"
)

const cloudflareSample = `{
  "result": {
    "ipv4_cidrs": ["173.245.48.0/20", "103.21.244.0/22", "173.245.48.0/24"],
    "ipv6_cidrs": ["2400:cb00::/32"],
    "etag": "38f79d050aa027e3be3865e495dcc9bc"
  },
  "success": true,
  "errors": [],
  "messages": []
}`

func TestParseCloudflareIPs(t *testing.T) {
	v4, v6, err := parseCloudflareIPs([]byte(cloudflareSample))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(v4) != 3 {
		t.Fatalf("v4 = %d, want 3", len(v4))
	}
	if len(v6) != 1 {
		t.Fatalf("v6 = %d, want 1", len(v6))
	}
	if got := v6[0].String(); got != "2400:cb00::/32" {
		t.Fatalf("v6[0] = %s", got)
	}
}

// A soft failure comes back as HTTP 200 with success:false. Without the explicit check
// that parses as an empty-but-valid range list, which is the one result that must never
// reach the renderer.
func TestParseCloudflareIPs_SoftFailureIsAnError(t *testing.T) {
	body := `{"result": null, "success": false, "errors": [{"code": 10000, "message": "Authentication error"}]}`
	_, _, err := parseCloudflareIPs([]byte(body))
	if err == nil {
		t.Fatal("expected an error for success:false")
	}
	if !strings.Contains(err.Error(), "10000") {
		t.Fatalf("error should carry the API code, got %v", err)
	}
}

func TestParseCloudflareIPs_Malformed(t *testing.T) {
	if _, _, err := parseCloudflareIPs([]byte("not json")); err == nil {
		t.Fatal("expected an error for malformed JSON")
	}
}

func TestAggregate(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),  // covered by the /8 below
		netip.MustParsePrefix("10.0.0.0/8"),   // covers the two 10.x entries
		netip.MustParsePrefix("192.0.2.0/24"), // distinct
		netip.MustParsePrefix("10.1.0.0/16"),  // covered by the /8
		netip.MustParsePrefix("192.0.2.0/24"), // exact duplicate
	}
	got := Aggregate(in)
	want := []string{"10.0.0.0/8", "192.0.2.0/24"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i, w := range want {
		if got[i].String() != w {
			t.Fatalf("got[%d] = %s, want %s", i, got[i], w)
		}
	}
}

func TestAggregate_Empty(t *testing.T) {
	if got := Aggregate(nil); got != nil {
		t.Fatalf("got %v, want nil", got)
	}
}
