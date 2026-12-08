package geoip

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ConnorsApps/nftables-geoip-go/maxmind"
)

// ipdbSubdir holds the raw GeoLite2 databases under OutputDir, apart from the .nft files.
const ipdbSubdir = "ipdb"

// IPDBPaths returns where Sync keeps the raw GeoLite2 ASN and Country .mmdb files.
func IPDBPaths(outputDir string) (asn, country string) {
	dir := filepath.Join(outputDir, ipdbSubdir)
	return filepath.Join(dir, "asn.mmdb"), filepath.Join(dir, "country.mmdb")
}

// syncIPDB refreshes both .mmdb files. Runs after the nft install so a failure here
// never holds back the firewall update; it still fails the sync so the overdue alert fires.
func (s *Syncer) syncIPDB(ctx context.Context) error {
	asnPath, countryPath := IPDBPaths(s.cfg.OutputDir)
	if err := os.MkdirAll(filepath.Dir(asnPath), 0755); err != nil {
		return fmt.Errorf("create ipdb dir: %w", err)
	}
	for _, db := range []struct{ edition, path string }{
		{maxmind.EditionASN, asnPath},
		{maxmind.EditionCountry, countryPath},
	} {
		data, err := maxmind.FetchDB(ctx, s.client, s.cfg.MaxMindLicenseKey, db.edition, s.startSpan)
		if err != nil {
			return fmt.Errorf("%s: %w", db.edition, err)
		}
		if err := writeFileAtomic(db.path, data); err != nil {
			return err
		}
	}
	return nil
}

// writeFileAtomic renames a temp file into place so readers never see a partial database.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
