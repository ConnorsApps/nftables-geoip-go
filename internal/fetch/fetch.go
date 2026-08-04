// Package fetch is the shared HTTP GET behind every upstream feed in this module.
package fetch

import (
	"context"
	"fmt"
	"io"
	"net/http"
)

// userAgent identifies this module to upstream feeds. Some endpoints (notably the
// Microsoft download page) reject the default Go user agent outright, so it is set on
// every request here rather than remembered per feed.
const userAgent = "nftables-geoip-go/1 (+https://github.com/ConnorsApps/nftables-geoip-go)"

// Bytes performs a GET and returns the whole body, treating any non-200 as an error.
func Bytes(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	return io.ReadAll(resp.Body)
}
