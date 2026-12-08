// Package maxmind downloads and parses the MaxMind GeoLite2 Country CSV bundle into
// country-attributed CIDR blocks. The HTTP download and the ZIP parsing are split so
// the parser can be unit-tested with an in-memory bundle and no network access.
package maxmind

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"path"
	"strings"

	"github.com/ConnorsApps/nftables-geoip-go/country"
)

// SpanHook starts a named span and returns an end function; see geoip.SpanHook.
type SpanHook = func(ctx context.Context, name string) (context.Context, func(error))

func callSpan(ctx context.Context, h SpanHook, name string) (context.Context, func(error)) {
	if h == nil {
		return ctx, func(error) {}
	}
	return h(ctx, name)
}

const urlTemplate = "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key=%s&suffix=zip"

// userAgent identifies this client to remote endpoints. Some providers (notably the
// Microsoft download page scraped by the Azure provider) reject the default Go
// user agent, so every request sends this instead.
const userAgent = "nftables-geoip-go/1 (+https://github.com/ConnorsApps/nftables-geoip-go)"

// redactKey hides the MaxMind license key in error messages. Transport errors from
// net/http are *url.Error values whose text contains the full request URL — including
// the license_key query parameter — so any error that may carry the URL must be passed
// through here before it is returned or logged.
func redactKey(err error, licenseKey string) error {
	if err == nil || licenseKey == "" {
		return err
	}
	msg := err.Error()
	if !strings.Contains(msg, licenseKey) {
		return err
	}
	return fmt.Errorf("%s", strings.ReplaceAll(msg, licenseKey, "REDACTED"))
}

// Result holds the parsed GeoLite2 Country data.
type Result struct {
	V4        []country.Block
	V6        []country.Block
	Locations country.Locations
}

// Fetch downloads the GeoLite2 Country CSV bundle with the given client and license
// key, then parses it. The client is supplied by the caller so transports (e.g. an
// instrumented one) can be injected. hook is optional; when non-nil it is called to
// record a "maxmind.fetch" span covering the download and parse.
func Fetch(ctx context.Context, client *http.Client, licenseKey string, hook SpanHook) (res Result, err error) {
	ctx, end := callSpan(ctx, hook, "maxmind.fetch")
	defer func() { end(err) }()

	body, err := download(ctx, client, fmt.Sprintf(urlTemplate, licenseKey), licenseKey)
	if err != nil {
		return Result{}, err
	}

	return Parse(body)
}

// download GETs url (which embeds licenseKey) and returns the body, redacting the key from errors.
func download(ctx context.Context, client *http.Client, url, licenseKey string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, redactKey(fmt.Errorf("build maxmind request: %w", err), licenseKey)
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, redactKey(fmt.Errorf("download maxmind: %w", err), licenseKey)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("maxmind download returned %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read maxmind body: %w", err)
	}
	return body, nil
}

// Editions of the binary GeoLite2 databases served as tar.gz, for FetchDB.
const (
	EditionASN     = "GeoLite2-ASN"
	EditionCountry = "GeoLite2-Country"
)

const (
	dbURLTemplate = "https://download.maxmind.com/app/geoip_download?edition_id=%s&license_key=%s&suffix=tar.gz"
	maxDBSize     = 256 << 20
	// Every MaxMind DB ends with this metadata marker; a cheap guard against installing an error page.
	mmdbMarker = "\xab\xcd\xefMaxMind.com"
)

// FetchDB downloads one binary GeoLite2 edition (EditionASN, EditionCountry) and returns the
// raw .mmdb file. hook is optional and records a "maxmind.fetch_db" span.
func FetchDB(ctx context.Context, client *http.Client, licenseKey, edition string, hook SpanHook) (db []byte, err error) {
	ctx, end := callSpan(ctx, hook, "maxmind.fetch_db")
	defer func() { end(err) }()

	body, err := download(ctx, client, fmt.Sprintf(dbURLTemplate, edition, licenseKey), licenseKey)
	if err != nil {
		return nil, err
	}
	return ExtractMMDB(body)
}

// ExtractMMDB returns the .mmdb entry of a MaxMind tar.gz bundle.
func ExtractMMDB(tgz []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, fmt.Errorf("open maxmind tar.gz: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("no .mmdb entry in maxmind tar.gz")
		}
		if err != nil {
			return nil, fmt.Errorf("read maxmind tar.gz: %w", err)
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, ".mmdb") {
			continue
		}
		db, err := io.ReadAll(io.LimitReader(tr, maxDBSize+1))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", h.Name, err)
		}
		if len(db) > maxDBSize {
			return nil, fmt.Errorf("%s exceeds %d bytes", h.Name, maxDBSize)
		}
		if !bytes.Contains(db[max(0, len(db)-128<<10):], []byte(mmdbMarker)) {
			return nil, fmt.Errorf("%s has no MaxMind DB metadata", h.Name)
		}
		return db, nil
	}
}

// Parse parses the GeoLite2 Country CSV ZIP bundle from raw bytes. Split out from
// Fetch so it can be unit-tested with an in-memory zip.
func Parse(body []byte) (Result, error) {
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return Result{}, fmt.Errorf("open maxmind zip: %w", err)
	}

	files := make(map[string]*zip.File)
	for _, f := range zr.File {
		// zip entry names include a directory prefix like GeoLite2-Country-CSV_20240101/
		files[path.Base(f.Name)] = f
	}

	locs, err := parseLocations(files["GeoLite2-Country-Locations-en.csv"])
	if err != nil {
		return Result{}, fmt.Errorf("parse locations: %w", err)
	}

	v4, err := parseBlocks(files["GeoLite2-Country-Blocks-IPv4.csv"], locs)
	if err != nil {
		return Result{}, fmt.Errorf("parse IPv4 blocks: %w", err)
	}

	v6, err := parseBlocks(files["GeoLite2-Country-Blocks-IPv6.csv"], locs)
	if err != nil {
		return Result{}, fmt.Errorf("parse IPv6 blocks: %w", err)
	}

	return Result{V4: v4, V6: v6, Locations: locs}, nil
}

func parseLocations(f *zip.File) (country.Locations, error) {
	if f == nil {
		return nil, fmt.Errorf("GeoLite2-Country-Locations-en.csv not found in zip")
	}

	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	r := csv.NewReader(rc)
	// skip header
	if _, err := r.Read(); err != nil {
		return nil, err
	}

	locs := make(country.Locations)
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		// columns: geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,is_in_european_union
		if len(row) < 5 {
			continue
		}
		geonameID := row[0]
		continentCode := row[2]
		alpha2 := row[4]
		if alpha2 == "" {
			continue // continent-level entry, skip
		}
		numeric, ok := isoNumericByAlpha2[alpha2]
		if !ok {
			continue
		}
		continent := continentNameByMaxMindCode[continentCode]
		if continent == "" {
			continue
		}
		locs[geonameID] = country.Info{
			Alpha2:    alpha2,
			Numeric:   numeric,
			Continent: continent,
		}
	}
	return locs, nil
}

func parseBlocks(f *zip.File, locs country.Locations) ([]country.Block, error) {
	if f == nil {
		return nil, fmt.Errorf("blocks CSV file not found in zip")
	}

	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	r := csv.NewReader(rc)
	// skip header
	if _, err := r.Read(); err != nil {
		return nil, err
	}

	var blocks []country.Block
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		// columns: network,geoname_id,registered_country_geoname_id,...
		if len(row) < 3 {
			continue
		}
		cidr := row[0]
		geonameID := row[1]
		if geonameID == "" {
			geonameID = row[2] // fall back to registered_country_geoname_id
		}
		if geonameID == "" {
			continue
		}

		info, ok := locs[geonameID]
		if !ok {
			continue
		}

		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}

		blocks = append(blocks, country.Block{
			Network: prefix.Masked(),
			Alpha2:  info.Alpha2,
			Numeric: info.Numeric,
		})
	}
	return blocks, nil
}
