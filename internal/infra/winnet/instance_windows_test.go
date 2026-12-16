//go:build windows

package winnet

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestNewerInstanceVersion(t *testing.T) {
	for _, tc := range []struct {
		incoming, running string
		want              bool
	}{
		{"v1.0.10", "1.0.9", true},
		{"1.0.5", "1.0.5-rc.2", true},
		{"1.0.5-rc.10", "1.0.5-rc.2", true},
		{"1.0.5-rc.2", "1.0.5", false},
		{"1.0.4+build", "v1.0.4", false},
		{"1.0.4", "1.0.5", false},
		{"1.0.5", "", false},
		{"1.0.5", "unknown", false},
		{"1.0.5", "1.0", false},
		{"2.broken.1", "1.0.4", false},
	} {
		if got := newerInstanceVersion(tc.incoming, tc.running); got != tc.want {
			t.Errorf("incoming %q, running %q: got %v, want %v", tc.incoming, tc.running, got, tc.want)
		}
	}
}

// Use private kernel objects so tests never signal the user's Vexel process.
func testInstanceNames() instanceNames {
	base := fmt.Sprintf(`Local\Vexel-Test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	return instanceNames{mutex: base, show: base + "-show", close: base + "-close"}
}

func TestInstanceHandoff(t *testing.T) {
	for _, tc := range []struct {
		name, incoming, running string
		force, replace          bool
	}{
		{"upgrade", "1.0.5", "1.0.4", false, true},
		{"same", "1.0.4", "1.0.4", false, false},
		{"older", "1.0.3", "1.0.4", false, false},
		{"unknown", "1.0.5", "", false, false},
		{"elevation", "1.0.4", "1.0.4", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			names := testInstanceNames()
			ctx := context.Background()
			events := make(chan string, 2)
			first, busy := names.acquire(ctx, tc.running, false, nil,
				func() { events <- "close" }, func() { events <- "show" })
			if busy {
				t.Fatal("first launch failed")
			}
			defer first.Close()

			started := make(chan bool, 1)
			go func() {
				next, busy := names.acquire(ctx, tc.incoming, tc.force, func() string { return tc.running }, nil, nil)
				next.Close()
				started <- !busy
			}()

			select {
			case signal := <-events:
				if tc.replace && signal != "close" || !tc.replace && signal != "show" {
					t.Fatalf("unexpected signal %q", signal)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("first instance did not receive a signal")
			}
			if tc.replace {
				select {
				case <-started:
					t.Fatal("second launch returned before first finished cleanup")
				case <-time.After(50 * time.Millisecond):
				}
				first.Close()
			}
			select {
			case got := <-started:
				if got != tc.replace {
					t.Fatalf("second launch started = %v, want %v", got, tc.replace)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("second launch did not finish")
			}
		})
	}
}

func TestInstanceExitTimeout(t *testing.T) {
	names := testInstanceNames()
	first, busy := names.acquire(context.Background(), "1.0.4", false, nil, nil, nil)
	if busy {
		t.Fatal("first launch failed")
	}
	defer first.Close()
	result := make(chan bool, 1)
	go func() { result <- names.requestExit(first.mutex, 50*time.Millisecond) }()
	if <-result {
		t.Fatal("timeout treated as successful handoff")
	}
}
