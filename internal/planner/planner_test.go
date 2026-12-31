package planner

import (
	"testing"

	"github.com/ayushrajdev9-dev/a2UniRun/internal/binfmt"
	"github.com/ayushrajdev9-dev/a2UniRun/internal/host"
)

func TestBuildPlanRoutes(t *testing.T) {
	// Native match
	p := BuildPlan(
		host.Profile{OS: "linux", Arch: "amd64", Backends: map[string]string{}},
		binfmt.Info{Path: "./app", Format: "ELF", OS: "linux", Arch: "amd64"},
		[]string{"--version"},
	)
	if p.Backend != "native" || !p.Ready {
		t.Fatalf("expected native ready, got %+v", p)
	}

	// Windows PE on Linux with wine64
	p = BuildPlan(
		host.Profile{OS: "linux", Arch: "amd64", Backends: map[string]string{"wine64": "/usr/bin/wine64"}},
		binfmt.Info{Path: "./app.exe", Format: "PE", OS: "windows", Arch: "amd64"},
		nil,
	)
	if p.Backend != "wine" || !p.Ready || p.Command[0] != "wine64" {
		t.Fatalf("expected wine64 plan, got %+v", p)
	}

	// macOS Mach-O on Linux with Darling
	p = BuildPlan(
		host.Profile{OS: "linux", Arch: "amd64", Backends: map[string]string{"darling": "/usr/bin/darling"}},
		binfmt.Info{Path: "./macbin", Format: "Mach-O", OS: "darwin", Arch: "amd64"},
		nil,
	)
	if p.Backend != "darling" || !p.Ready {
		t.Fatalf("expected darling plan, got %+v", p)
	}

	// Matrix covers full 6x6 = 36 combinations
	if len(Matrix()) != 36 {
		t.Fatalf("expected 36 matrix rows, got %d", len(Matrix()))
	}
}
