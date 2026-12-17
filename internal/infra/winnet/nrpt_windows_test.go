//go:build windows

package winnet

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"

	"tunnelrouter/internal/domain"
)

// Exercise Windows registry operations without touching DNS policy or the real cache.
func testNRPT(t *testing.T) (nrptRegistry, *int) {
	t.Helper()
	flushes := 0
	r := nrptRegistry{
		hive:  registry.CURRENT_USER,
		path:  fmt.Sprintf(`Software\Vexel-NRPT-Test-%d-%d`, os.Getpid(), time.Now().UnixNano()),
		flush: func() { flushes++ },
	}
	key, exists, err := registry.CreateKey(r.hive, r.path, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	key.Close()
	if exists {
		t.Fatal("test registry path already exists")
	}
	t.Cleanup(func() {
		if err := r.removeMatching(func(string, string) bool { return true }); err != nil {
			t.Error(err)
		}
		if err := registry.DeleteKey(r.hive, r.path); err != nil {
			t.Error(err)
		}
	})
	return r, &flushes
}

func checkNRPT(t *testing.T, r nrptRegistry, name, dns string, want ...string) {
	t.Helper()
	ns, err := r.readNamespaces(name)
	if dns == "" {
		if !errors.Is(err, registry.ErrNotExist) {
			t.Fatalf("expected %s to be absent, got %v, %v", name, ns, err)
		}
		return
	}
	if err != nil || !slices.Equal(ns, want) {
		t.Fatalf("%s namespaces: got %v, want %v, err %v", name, ns, want, err)
	}
	k, err := registry.OpenKey(r.hive, r.path+`\`+name, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if servers, _, err := k.GetStringValue("GenericDNSServers"); err != nil || servers != dns {
		t.Fatalf("%s servers: got %q, want %q, err %v", name, servers, dns, err)
	}
	if comment, _, err := k.GetStringValue("Comment"); err != nil || comment != name {
		t.Fatalf("%s has unexpected comment %q: %v", name, comment, err)
	}
}

func TestNRPTCatchAllSurvivesExceptionsAndSessionRevert(t *testing.T) {
	r, flushes := testNRPT(t)
	tun := []string{"1.1.1.1", "8.8.8.8"}
	direct := []string{"192.168.1.1"}
	ad := domain.ActiveDirectoryInfo{Joined: true, DomainName: "corp.test"}
	if err := r.applyTUN(tun, direct, []string{"direct.test"}, ad); err != nil {
		t.Fatal(err)
	}
	if *flushes == 0 {
		t.Fatal("connect did not flush DNS")
	}
	checkNRPT(t, r, nrptKeyTUNCatchAll, "1.1.1.1;8.8.8.8", ".")
	checkNRPT(t, r, nrptKeyTUNBypass, direct[0], ".corp.test", ".direct.test", "corp.test", "direct.test")
	before := *flushes
	if err := r.addServerBypass("Node.test.", direct); err != nil {
		t.Fatal(err)
	}
	if *flushes == before {
		t.Fatal("server change did not flush DNS")
	}
	checkNRPT(t, r, nrptKeyTUNCatchAll, "1.1.1.1;8.8.8.8", ".")
	for _, group := range []string{nrptKeyDirect, nrptKeyAD} {
		if _, err := r.writeGroup(group, []string{"session.test"}, direct); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.removeSession(); err != nil {
		t.Fatal(err)
	}
	checkNRPT(t, r, nrptKeyAD, "")
	checkNRPT(t, r, nrptKeyDirect, "")
	checkNRPT(t, r, nrptKeyTUNCatchAll, "1.1.1.1;8.8.8.8", ".")
	checkNRPT(t, r, nrptKeyTUNBypass, direct[0], ".corp.test", ".direct.test", ".node.test", "corp.test", "direct.test", "node.test")
}

func TestNRPTReconnectRemovesStaleBypassAndKeepsSession(t *testing.T) {
	r, _ := testNRPT(t)
	for _, name := range []string{nrptKeyDirect, "OtherApp", "legacy"} {
		if _, err := r.writeGroup(name, []string{"local.test"}, []string{"127.0.0.53"}); err != nil {
			t.Fatal(err)
		}
	}
	k, err := registry.OpenKey(r.hive, r.path+`\legacy`, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	err = k.SetStringValue("Comment", legacyTUNComment)
	k.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.applyTUN([]string{"1.1.1.1"}, []string{"192.168.1.1"}, []string{"old.test"}, domain.ActiveDirectoryInfo{}); err != nil {
		t.Fatal(err)
	}
	checkNRPT(t, r, "legacy", "")
	if err := r.applyTUN([]string{"8.8.8.8"}, nil, nil, domain.ActiveDirectoryInfo{}); err != nil {
		t.Fatal(err)
	}
	checkNRPT(t, r, nrptKeyTUNBypass, "")
	if err := r.applyTUN([]string{"0.0.0.0"}, nil, nil, domain.ActiveDirectoryInfo{}); err == nil {
		t.Fatal("accepted empty TUN resolver list")
	}
	checkNRPT(t, r, nrptKeyTUNCatchAll, "8.8.8.8", ".")
	if err := r.removeTUN(); err != nil {
		t.Fatal(err)
	}
	checkNRPT(t, r, nrptKeyTUNCatchAll, "")
	checkNRPT(t, r, nrptKeyDirect, "127.0.0.53", "local.test")
	checkNRPT(t, r, "OtherApp", "127.0.0.53", "local.test")
}
