package groups

import "testing"

// Pure unit test — runs always, no condor needed. Locks down the
// "default to 9618 when the operator types a bare hostname" behaviour
// the matcher relies on so cedar's collector dial doesn't fail with
// "missing port in address".
func TestNormalizePoolAddress(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"empty", "", ""},
		{"whitespace trims to empty", "   ", ""},
		{"bare hostname appends default port", "collector.example.org", "collector.example.org:9618"},
		{"bare ipv4 appends default port", "127.0.0.1", "127.0.0.1:9618"},
		{"host:port left alone", "collector.example.org:9618", "collector.example.org:9618"},
		{"host:custom-port left alone", "collector.example.org:12345", "collector.example.org:12345"},
		{"ipv4:port left alone", "127.0.0.1:9618", "127.0.0.1:9618"},
		{"bare ipv6 gets bracketed and ported", "::1", "[::1]:9618"},
		{"bracketed ipv6:port left alone", "[::1]:9618", "[::1]:9618"},
		{"sinful left alone", "<127.0.0.1:9618?addrs=127.0.0.1-9618&sock=collector>", "<127.0.0.1:9618?addrs=127.0.0.1-9618&sock=collector>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizePoolAddress(tc.in); got != tc.want {
				t.Errorf("normalizePoolAddress(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
