# nftables-geoip-go

Generate [nftables](https://nftables.org) map/set files from [MaxMind GeoLite2
Country](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) data plus
cloud-provider datacenter CIDRs (AWS, GCP, DigitalOcean, Azure) — to mark or filter
traffic by country of origin and to flag datacenter/cloud IPs.

Requires a free MaxMind license key ([maxmind.com](https://www.maxmind.com)), passed via
`MAXMIND_LICENSE_KEY` (CLI) or `Config.MaxMindLicenseKey` (library).

## Library usage

```go
import geoip "github.com/ConnorsApps/nftables-geoip-go"

s := geoip.New(geoip.Config{
    OutputDir:         "/etc/nftables/generated",
    TrustedCountries:  []string{"us", "de", "fr"}, // ISO alpha-2; the "interesting" maps
    MaxMindLicenseKey: os.Getenv("MAXMIND_LICENSE_KEY"),
})

s.Sync(ctx)   // one-shot: download → sanity-check → render → validate → install
go s.Run(ctx) // sync now, then every SyncInterval (default 7 days) until ctx cancelled
```

Only `OutputDir` and `MaxMindLicenseKey` are required; `New` defaults every other field.

## Configuration

| `Config` field | CLI flag / env var | Default | Purpose |
|----------------|--------------------|---------|---------|
| `OutputDir` | `-out` / `GEOIP_OUTPUT_DIR` | `.` | output directory |
| `TrustedCountries` | `-countries` / `GEOIP_COUNTRIES` | a default set | ISO alpha-2 codes for the "interesting" maps |
| `Providers` | `-providers` / `GEOIP_PROVIDERS` | `all` | `aws,gcp,digitalocean,azure` \| `all` \| `none` |
| `CIDRSets` | `-cidr-sets` / `GEOIP_CIDR_SETS` | `none` | plain membership sets: `cloudflare` \| `all` \| `none` |
| `SkipValidate` | `-skip-validate` / `GEOIP_SKIP_VALIDATE` | lib `false`, CLI `true` | skip `nft -c` check and reload |
| `NFTablesConfPath` | `-nftables-conf` / `GEOIP_NFTABLES_CONF` | `/etc/nftables.conf` | config used for validation |
| `IncludeDir` | `-include-dir` / `GEOIP_INCLUDE_DIR` | `OutputDir` | include prefix rewritten during validation |
| `MaxMindLicenseKey` | `MAXMIND_LICENSE_KEY` | — | MaxMind license key |
| `SyncInterval` | — | 7 days | `Run` repeat interval |
| `ReloadCommand` | — | `sudo systemctl reload nftables` | run after install |
| `HTTPClient` | — | `&http.Client{Timeout: 60s}` | inject an instrumented transport |
| `Logger` | `-log-level`, `-log-format` | discards / `info`, `text` | `*slog.Logger` |
| `StartSpan` | — | no-op | `SpanHook` — bridge spans to your tracer |
| `OnSync` | — | no-op | `MetricsHook` — record sync duration/result |

CLI: `MAXMIND_LICENSE_KEY=… go run ./cmd/geoip-gen -out /etc/nftables/generated`

### Observability hooks

The library imports no tracing/metrics package; it calls hooks you provide. See
`cmd/geoip-gen` for a minimal OpenTelemetry wiring.

```go
type SpanHook    func(ctx context.Context, name string) (context.Context, func(error))
type MetricsHook func(ctx context.Context, d time.Duration, err error)
```

### Custom datacenter providers

Pass your own via `Config.Providers`, optionally combined with `datacenter.Default()`.

```go
type Provider interface {
    Name() string
    Fetch(ctx context.Context, client *http.Client) (v4, v6 []netip.Prefix, err error)
}
```

### CIDR sets

`Config.Providers` fetches ranges in order to *mark* them, so a later rule can drop
them. `Config.CIDRSets` is the other half: ranges rendered as a plain nftables set,
matched by membership, for ranges you want to recognise rather than block.

```go
geoip.Config{
    CIDRSets: []cidrset.Source{cidrset.Cloudflare{}},
}
```

Source `cloudflare` renders `cloudflare-ipv4.nft` holding `set cloudflare4` and
`cloudflare-ipv6.nft` holding `set cloudflare6`, so a rule can say:

```nft
ip saddr @cloudflare4 accept
```

Implement `cidrset.Source` (same shape as `datacenter.Provider`) for your own.

Unlike datacenter providers, these are **opt-in and have no default**, because each
configured source becomes a hard dependency of every sync: if a source returns nothing,
the sanity checks reject the whole sync and the previous files stay installed. That is
deliberate — an allow-set does not fail safe when it empties. A rule shaped like
`ip saddr != @cloudflare4 drop` matches *everything* the moment the set has no
elements, so a dark feed would take the protected service offline rather than merely
lose an exemption.

## Generated files

| File | Contents |
|------|----------|
| `geoip-def-all.nft` | all country `define`s, continent numerics, `continent_code` map |
| `geoip-def-<continent>.nft` | per-continent country `define`s |
| `geoip-ipv4-interesting.nft` / `geoip-ipv6-interesting.nft` | CIDR → country-mark maps, filtered to `TrustedCountries` |
| `datacenter-ipv4.nft` / `datacenter-ipv6.nft` | cloud-provider CIDR → mark maps |
| `<name>-ipv4.nft` / `<name>-ipv6.nft` | plain membership sets from `CIDRSets`, e.g. `cloudflare4` / `cloudflare6` |
| `ipdb/asn.mmdb` / `ipdb/country.mmdb` | raw GeoLite2 ASN and Country databases, refreshed atomically every sync after the nft install (a failed download fails the sync but not the firewall update); paths via `geoip.IPDBPaths(outputDir)` |

Country marks are the ISO 3166-1 numeric code (US → 840); continent marks are 1–6
(africa, asia, europe, americas, oceania, antarctica).

## nftables integration

`include` the generated files into a table and use the maps/sets to mark or filter:

```nft
table inet geoip {
    include "/etc/nftables/generated/geoip-def-all.nft"
    include "/etc/nftables/generated/geoip-ipv4-interesting.nft"
    include "/etc/nftables/generated/geoip-ipv6-interesting.nft"
    include "/etc/nftables/generated/datacenter-ipv4.nft"
    include "/etc/nftables/generated/datacenter-ipv6.nft"

    chain geoip-mark {
        type filter hook prerouting priority mangle; policy accept;
        # Restore the mark for established flows and move on.
        ct state { related, established } ct mark != 0x0 meta mark set ct mark return

        ct state new meta mark set ip  saddr map @geoip4
        ct state new meta mark set ip6 saddr map @geoip6
        # Datacenter mark overrides the country mark so a later rule can target it.
        ct state new ip  saddr @datacenter4 meta mark set 0xdead
        ct state new ip6 saddr @datacenter6 meta mark set 0xdead
    }
}
```

Downstream chains match `meta mark` against the `$<country>` / `$<continent>` defines
(e.g. `meta mark $us accept`, `meta mark $europe ...`) or drop `0xdead` datacenter traffic.

## Data sources

- MaxMind GeoLite2 Country CSV, plus the GeoLite2 ASN and Country `.mmdb` editions (`MAXMIND_LICENSE_KEY` required)
- AWS `ip-ranges.json`, GCP `cloud.json`, DigitalOcean geo CSV, Azure ServiceTags
