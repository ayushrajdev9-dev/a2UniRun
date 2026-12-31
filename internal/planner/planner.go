package planner

import (
	"fmt"
	"strings"

	"github.com/ayushrajdev9-dev/a2UniRun/internal/binfmt"
	"github.com/ayushrajdev9-dev/a2UniRun/internal/host"
)

// Plan describes how a2unirun intends to execute a target binary on the current host.
type Plan struct {
	Target     binfmt.Info `json:"target"`
	HostOS     string      `json:"host_os"`
	HostArch   string      `json:"host_arch"`
	Backend    string      `json:"backend"`      // native | rosetta | wine | darling | box64 | fex | qemu-user | wsl | docker | lima | qemu-vm | unavailable
	Strategy   string      `json:"strategy"`     // direct | translation | user-emu | container | vm
	Ready      bool        `json:"ready"`
	Command    []string    `json:"command,omitempty"`
	InstallCmd string      `json:"install_cmd,omitempty"`
	Reason     string      `json:"reason"`
	Notes      []string    `json:"notes,omitempty"`
}

// MatrixRow describes theoretical support for one (host -> target) pair.
type MatrixRow struct {
	Host   string `json:"host"`
	Target string `json:"target"`
	Best   string `json:"best_backend"`
	Mode   string `json:"mode"`
	Notes  string `json:"notes"`
}

// BuildPlan picks the fastest legal execution backend for target on profile.
func BuildPlan(profile host.Profile, target binfmt.Info, args []string) Plan {
	p := Plan{
		Target:   target,
		HostOS:   profile.OS,
		HostArch: profile.Arch,
		Backend:  "unavailable",
		Strategy: "none",
	}

	if target.Format == "Script" || target.OS == "unknown" {
		p.Backend = "native"
		p.Strategy = "direct"
		p.Ready = true
		p.Command = append([]string{target.Path}, args...)
		p.Reason = "Script or unknown format — attempting direct execution."
		return p
	}

	// Universal Mach-O binary matching host arch counts as native on macOS.
	if profile.OS == "darwin" && target.Format == "Mach-O Universal" {
		for _, a := range target.Arches {
			if a == profile.Arch {
				p.Backend = "native"
				p.Strategy = "direct"
				p.Ready = true
				p.Command = append([]string{target.Path}, args...)
				p.Reason = fmt.Sprintf("Universal binary includes native %s slice.", profile.Arch)
				return p
			}
		}
	}

	// Exact native match.
	if target.OS == profile.OS && (target.Arch == profile.Arch || target.Arch == "any") {
		p.Backend = "native"
		p.Strategy = "direct"
		p.Ready = true
		p.Command = append([]string{target.Path}, args...)
		p.Reason = fmt.Sprintf("Exact native match (%s/%s).", profile.OS, profile.Arch)
		return p
	}

	switch profile.OS {
	case "linux":
		return planOnLinux(p, profile, target, args)
	case "darwin":
		return planOnDarwin(p, profile, target, args)
	case "windows":
		return planOnWindows(p, profile, target, args)
	default:
		p.Reason = fmt.Sprintf("Unsupported host OS %q.", profile.OS)
		return p
	}
}

func planOnLinux(p Plan, prof host.Profile, t binfmt.Info, args []string) Plan {
	switch t.OS {
	case "linux":
		// Cross-arch Linux ELF.
		if t.Arch == "amd64" && prof.Arch == "arm64" {
			if prof.Has("FEXInterpreter") {
				p.Backend, p.Strategy, p.Ready = "fex", "translation", true
				p.Command = append([]string{"FEXInterpreter", t.Path}, args...)
				p.Reason = "Translating linux/amd64 on linux/arm64 via FEX-Emu."
				return p
			}
			if prof.Has("box64") {
				p.Backend, p.Strategy, p.Ready = "box64", "translation", true
				p.Command = append([]string{"box64", t.Path}, args...)
				p.Reason = "Translating linux/amd64 on linux/arm64 via Box64."
				return p
			}
			if prof.Has("qemu-x86_64") {
				p.Backend, p.Strategy, p.Ready = "qemu-user", "user-emu", true
				p.Command = append([]string{"qemu-x86_64", t.Path}, args...)
				p.Reason = "Emulating linux/amd64 via qemu-x86_64 user-mode."
				return p
			}
			p.Backend, p.Strategy = "qemu-user", "user-emu"
			p.InstallCmd = "sudo apt install qemu-user-static  # or install box64 / FEX-Emu for higher speed"
			p.Reason = "No x86_64 Linux translator found."
			return p
		}
		if t.Arch == "arm64" && prof.Arch == "amd64" {
			if prof.Has("qemu-aarch64") {
				p.Backend, p.Strategy, p.Ready = "qemu-user", "user-emu", true
				p.Command = append([]string{"qemu-aarch64", t.Path}, args...)
				p.Reason = "Emulating linux/arm64 via qemu-aarch64 user-mode."
				return p
			}
			p.Backend, p.Strategy = "qemu-user", "user-emu"
			p.InstallCmd = "sudo apt install qemu-user-static  # or sudo pacman -S qemu-user"
			p.Reason = "qemu-aarch64 is required to run linux/arm64 binaries on linux/amd64."
			return p
		}
		p.Reason = fmt.Sprintf("No Linux user-mode translator registered for %s.", t.Arch)
		p.InstallCmd = "sudo apt install qemu-user-static"
		return p

	case "windows":
		if t.Arch == "amd64" || t.Arch == "386" {
			if prof.Has("wine64") {
				p.Backend, p.Strategy, p.Ready = "wine", "translation", true
				p.Command = append([]string{"wine64", t.Path}, args...)
				p.Reason = "Running Windows PE directly via Wine64."
				return p
			}
			if prof.Has("wine") {
				p.Backend, p.Strategy, p.Ready = "wine", "translation", true
				p.Command = append([]string{"wine", t.Path}, args...)
				p.Reason = "Running Windows PE directly via Wine."
				return p
			}
			p.Backend, p.Strategy = "wine", "translation"
			p.InstallCmd = "sudo apt install wine64  # or sudo pacman -S wine"
			p.Reason = "Wine is required to run Windows PE binaries on Linux."
			return p
		}
		p.Backend, p.Strategy = "qemu-vm", "vm"
		p.InstallCmd = "sudo apt install qemu-system-arm"
		p.Reason = "Windows ARM64 apps on Linux require a QEMU ARM64 VM (or WoA image)."
		p.Notes = []string{"Wine ARM64EC support is evolving; VM yields highest compatibility."}
		return p

	case "darwin":
		if prof.Has("darling") {
			p.Backend, p.Strategy, p.Ready = "darling", "translation", true
			p.Command = append([]string{"darling", "shell", t.Path}, args...)
			p.Reason = "Running macOS Mach-O CLI binary via Darling translation layer."
			p.Notes = []string{"Darling supports many CLI Mach-O tools; full Cocoa GUI apps vary."}
			return p
		}
		p.Backend, p.Strategy = "darling", "translation"
		p.InstallCmd = "Install Darling (https://www.darlinghq.org/) for Mach-O CLI binaries on Linux"
		p.Reason = "Darling is not installed; full macOS VMs are only licensed on Apple hardware."
		p.Notes = []string{"a2unirun never ships proprietary OS images or bypasses licensing."}
		return p
	}
	return p
}

func planOnDarwin(p Plan, prof host.Profile, t binfmt.Info, args []string) Plan {
	switch t.OS {
	case "darwin":
		if prof.Arch == "arm64" && t.Arch == "amd64" {
			p.Backend, p.Strategy, p.Ready = "rosetta", "translation", prof.Has("arch")
			p.Command = append([]string{"arch", "-x86_64", t.Path}, args...)
			p.InstallCmd = "softwareupdate --install-rosetta --agree-to-license"
			p.Reason = "Translating darwin/amd64 on Apple Silicon via Rosetta 2."
			return p
		}
		p.Reason = "Intel macOS cannot run native arm64 Mach-O binaries."
		return p

	case "linux":
		if prof.Has("docker") {
			plat := "linux/" + t.Arch
			p.Backend, p.Strategy, p.Ready = "docker", "container", true
			p.Command = []string{"docker", "run", "--rm", "--platform", plat, "-v", ".:/work", "-w", "/work", "alpine", "./" + t.Path}
			p.Reason = fmt.Sprintf("Running %s/%s inside Linux container (OrbStack/Docker/Colima).", t.OS, t.Arch)
			return p
		}
		if prof.Has("lima") {
			p.Backend, p.Strategy, p.Ready = "lima", "vm", true
			p.Command = append([]string{"limactl", "shell", "default", t.Path}, args...)
			p.Reason = "Running Linux binary inside Lima VM using Apple Virtualization.framework."
			return p
		}
		p.Backend, p.Strategy = "lima", "vm"
		p.InstallCmd = "brew install lima && limactl start  # or install OrbStack / Colima"
		p.Reason = "Install Lima, Colima, or Docker to run Linux x86_64/arm64 binaries on macOS."
		return p

	case "windows":
		if prof.Has("wine64") || prof.Has("wine") {
			bin := "wine"
			if prof.Has("wine64") {
				bin = "wine64"
			}
			p.Backend, p.Strategy, p.Ready = "wine", "translation", true
			p.Command = append([]string{bin, t.Path}, args...)
			p.Reason = "Running Windows PE via Wine on macOS."
			return p
		}
		p.Backend, p.Strategy = "wine", "translation"
		p.InstallCmd = "brew install --cask wine-stable  # or Whisky / CrossOver"
		p.Reason = "Wine/Whisky is required to run Windows apps on macOS."
		return p
	}
	return p
}

func planOnWindows(p Plan, prof host.Profile, t binfmt.Info, args []string) Plan {
	switch t.OS {
	case "windows":
		if prof.Arch == "arm64" && (t.Arch == "amd64" || t.Arch == "386") {
			p.Backend, p.Strategy, p.Ready = "native", "translation", true
			p.Command = append([]string{t.Path}, args...)
			p.Reason = "Windows on ARM executes x86/x64 PE binaries via built-in Prism emulation."
			return p
		}
		p.Reason = "Windows x86_64 hosts require a VM (QEMU) to execute native windows/arm64 binaries."
		p.Backend, p.Strategy = "qemu-vm", "vm"
		p.InstallCmd = "winget install SoftwareFreedomConservancy.QEMU"
		return p

	case "linux":
		if prof.Has("wsl") {
			p.Backend, p.Strategy, p.Ready = "wsl", "vm", true
			p.Command = append([]string{"wsl", "--", t.Path}, args...)
			p.Reason = "Running Linux binary inside WSL2."
			p.Notes = []string{"Install qemu-user-static inside WSL2 for cross-arch Linux binaries."}
			return p
		}
		p.Backend, p.Strategy = "wsl", "vm"
		p.InstallCmd = "wsl --install"
		p.Reason = "Enable WSL2 to run Linux x86_64/arm64 apps natively on Windows."
		return p

	case "darwin":
		p.Backend, p.Strategy = "unavailable", "vm"
		p.Reason = "macOS guest execution is only licensed on Apple hardware."
		p.Notes = []string{"Cross-compile Mach-O binaries or run CI builds on macOS runners (e.g. GitHub Actions macos-latest)."}
		return p
	}
	return p
}

// Matrix returns the full 6x6 capability routing table across Linux, macOS, and Windows (amd64 + arm64).
func Matrix() []MatrixRow {
	hosts := []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64"}
	targets := hosts
	rows := make([]MatrixRow, 0, len(hosts)*len(targets))
	for _, h := range hosts {
		hp := strings.Split(h, "/")
		for _, t := range targets {
			tp := strings.Split(t, "/")
			plan := BuildPlan(
				host.Profile{OS: hp[0], Arch: hp[1], Backends: map[string]string{}},
				binfmt.Info{Path: "app", Format: formatForOS(tp[0]), OS: tp[0], Arch: tp[1]},
				nil,
			)
			rows = append(rows, MatrixRow{
				Host:   h,
				Target: t,
				Best:   plan.Backend,
				Mode:   plan.Strategy,
				Notes:  plan.Reason,
			})
		}
	}
	return rows
}

func formatForOS(osName string) string {
	switch osName {
	case "linux":
		return "ELF"
	case "windows":
		return "PE"
	case "darwin":
		return "Mach-O"
	default:
		return "Unknown"
	}
}
