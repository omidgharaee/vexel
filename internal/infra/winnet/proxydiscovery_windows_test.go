//go:build windows

package winnet

import (
	"testing"
	"unsafe"
)

func TestOpenFileNameStructSize(t *testing.T) {
	if got := unsafe.Sizeof(openFileNameW{}); got != 152 {
		t.Fatalf("sizeof(openFileNameW) = %d, want 152", got)
	}
}

func TestParseWindowsProxyServerString(t *testing.T) {
	items := parseWindowsProxyServerString("http=127.0.0.1:10809;socks=127.0.0.1:10808")
	if len(items) != 2 {
		t.Fatalf("expected 2 parsed proxy items, got %d", len(items))
	}
	if items[0].Scheme != "http" || items[0].Address != "127.0.0.1:10809" {
		t.Fatalf("unexpected first item: %+v", items[0])
	}
	if items[1].Scheme != "socks5" || items[1].Address != "127.0.0.1:10808" {
		t.Fatalf("unexpected second item: %+v", items[1])
	}
}

func TestActiveProxyDiscoveryRunsCleanly(t *testing.T) {
	disc := NewWindowsProxyDiscovery(NewWindowsProcessInspector())
	list, err := disc.ListActiveProxies()
	if err != nil {
		t.Fatalf("ListActiveProxies failed: %v", err)
	}
	t.Logf("Discovered %d active local/system proxies", len(list))
	for _, p := range list {
		t.Logf("  %s", p.Label)
	}
}
