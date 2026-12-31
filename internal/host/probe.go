package host

import (
	"os"
	"os/exec"
	"runtime"
)

// Profile captures the current machine OS, CPU architecture, hardware accel, and installed backends.
type Profile struct {
	OS           string            `json:"os"`
	Arch         string            `json:"arch"`
	NumCPU       int               `json:"num_cpu"`
	KVM          bool              `json:"kvm"`
	HVF          bool              `json:"hvf"`
	WHPX         bool              `json:"whpx"`
	Backends     map[string]string `json:"backends"`
}

var probedBinaries = []string{
	"wine",
	"wine64",
	"proton",
	"darling",
	"box64",
	"FEXInterpreter",
	"qemu-x86_64",
	"qemu-aarch64",
	"qemu-system-x86_64",
	"qemu-system-aarch64",
	"docker",
	"podman",
	"lima",
	"limactl",
	"wsl",
	"arch", // Rosetta 2 wrapper on Apple Silicon (/usr/bin/arch)
}

// Probe inspects the local machine without making network calls.
func Probe() Profile {
	p := Profile{
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		NumCPU:   runtime.NumCPU(),
		Backends: make(map[string]string),
	}

	if p.OS == "linux" {
		if st, err := os.Stat("/dev/kvm"); err == nil && !st.IsDir() {
			p.KVM = true
		}
	}
	if p.OS == "darwin" {
		p.HVF = true
	}
	if p.OS == "windows" {
		p.WHPX = true
	}

	for _, bin := range probedBinaries {
		if full, err := exec.LookPath(bin); err == nil {
			p.Backends[bin] = full
		}
	}
	return p
}

// Has returns true if the named backend binary is installed on PATH.
func (p Profile) Has(name string) bool {
	_, ok := p.Backends[name]
	return ok
}
