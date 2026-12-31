package host

import (
	"runtime"
	"testing"
)

func TestProbeMatchesRuntime(t *testing.T) {
	prof := Probe()
	if prof.OS != runtime.GOOS {
		t.Fatalf("expected OS %q, got %q", runtime.GOOS, prof.OS)
	}
	if prof.Arch != runtime.GOARCH {
		t.Fatalf("expected Arch %q, got %q", runtime.GOARCH, prof.Arch)
	}
	if prof.NumCPU < 1 {
		t.Fatalf("expected NumCPU >= 1, got %d", prof.NumCPU)
	}
	if prof.Has("nonexistent-backend-xyz") {
		t.Fatalf("unexpected backend match")
	}
}
