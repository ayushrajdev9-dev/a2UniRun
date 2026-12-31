package binfmt

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Info describes the detected target OS, format, and CPU architecture of a binary.
type Info struct {
	Path      string   `json:"path"`
	Format    string   `json:"format"`    // ELF | PE | Mach-O | Mach-O Universal | Script | Unknown
	OS        string   `json:"os"`        // linux | windows | darwin | unknown
	Arch      string   `json:"arch"`      // amd64 | arm64 | 386 | arm | riscv64 | unknown
	Arches    []string `json:"arches,omitempty"`
	Bits      int      `json:"bits,omitempty"`
	IsGUIHint bool     `json:"is_gui_hint,omitempty"`
	Detail    string   `json:"detail,omitempty"`
}

const (
	// Mach-O magic numbers
	machoMagic32LE = 0xcefaedfe
	machoMagic64LE = 0xcffaedfe
	machoMagic32BE = 0xfeedface
	machoMagic64BE = 0xfeedfacf
	machoFatBE     = 0xcafebabe
	machoFatLE     = 0xbebafeca

	// Mach-O CPU types
	machoCPUX86   = 7
	machoCPUX64   = 0x01000007
	machoCPUARM   = 12
	machoCPUARM64 = 0x0100000c
)

// Detect reads header bytes from path and identifies OS, binary format, and CPU architecture.
func Detect(path string) (Info, error) {
	f, err := os.Open(path)
	if err != nil {
		return Info{}, err
	}
	defer f.Close()

	buf := make([]byte, 4096)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return Info{}, err
	}
	buf = buf[:n]
	return ParseBytes(path, buf), nil
}

// ParseBytes identifies OS, binary format, and architecture from raw header bytes.
func ParseBytes(path string, buf []byte) Info {
	info := Info{
		Path:   path,
		Format: "Unknown",
		OS:     "unknown",
		Arch:   "unknown",
	}
	if len(buf) < 4 {
		return info
	}

	// 1. Shebang scripts
	if buf[0] == '#' && buf[1] == '!' {
		line := strings.SplitN(string(buf), "\n", 2)[0]
		info.Format = "Script"
		info.OS = "linux"
		info.Arch = "any"
		info.Detail = strings.TrimSpace(line)
		return info
	}

	// 2. ELF (Linux / BSD)
	if len(buf) >= 20 && buf[0] == 0x7f && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F' {
		info.Format = "ELF"
		info.OS = "linux"
		if buf[4] == 1 {
			info.Bits = 32
		} else if buf[4] == 2 {
			info.Bits = 64
		}
		var order binary.ByteOrder = binary.LittleEndian
		if buf[5] == 2 {
			order = binary.BigEndian
		}
		eMachine := order.Uint16(buf[18:20])
		switch eMachine {
		case 0x03:
			info.Arch = "386"
		case 0x3e:
			info.Arch = "amd64"
		case 0x28:
			info.Arch = "arm"
		case 0xb7:
			info.Arch = "arm64"
		case 0xf3:
			info.Arch = "riscv64"
		default:
			info.Detail = fmt.Sprintf("e_machine=0x%x", eMachine)
		}
		return info
	}

	// 3. PE / COFF (Windows)
	if len(buf) >= 64 && buf[0] == 'M' && buf[1] == 'Z' {
		info.Format = "PE"
		info.OS = "windows"
		peOff := int(binary.LittleEndian.Uint32(buf[60:64]))
		if peOff > 0 && peOff+6 <= len(buf) &&
			buf[peOff] == 'P' && buf[peOff+1] == 'E' && buf[peOff+2] == 0 && buf[peOff+3] == 0 {
			machine := binary.LittleEndian.Uint16(buf[peOff+4 : peOff+6])
			switch machine {
			case 0x014c:
				info.Arch = "386"
				info.Bits = 32
			case 0x8664:
				info.Arch = "amd64"
				info.Bits = 64
			case 0xaa64:
				info.Arch = "arm64"
				info.Bits = 64
			case 0x01c0, 0x01c4:
				info.Arch = "arm"
				info.Bits = 32
			default:
				info.Detail = fmt.Sprintf("pe_machine=0x%x", machine)
			}
		} else {
			info.Detail = "MZ stub without PE header inside first 4KB"
		}
		return info
	}

	// 4. Mach-O & Fat Universal Mach-O (macOS)
	magicBE := binary.BigEndian.Uint32(buf[0:4])
	switch magicBE {
	case machoMagic32BE, machoMagic64BE:
		info.Format = "Mach-O"
		info.OS = "darwin"
		if magicBE == machoMagic64BE {
			info.Bits = 64
		} else {
			info.Bits = 32
		}
		if len(buf) >= 8 {
			info.Arch = machoCPUToArch(binary.BigEndian.Uint32(buf[4:8]))
		}
		return info
	case machoMagic32LE, machoMagic64LE:
		info.Format = "Mach-O"
		info.OS = "darwin"
		if magicBE == machoMagic64LE {
			info.Bits = 64
		} else {
			info.Bits = 32
		}
		if len(buf) >= 8 {
			info.Arch = machoCPUToArch(binary.LittleEndian.Uint32(buf[4:8]))
		}
		return info
	case machoFatBE, machoFatLE:
		// Guard against Java class files which also start with 0xcafebabe (nfat_arch is small, <= 16).
		if len(buf) >= 8 {
			order := binary.ByteOrder(binary.BigEndian)
			if magicBE == machoFatLE {
				order = binary.LittleEndian
			}
			nArch := int(order.Uint32(buf[4:8]))
			if nArch > 0 && nArch <= 16 && len(buf) >= 8+nArch*20 {
				info.Format = "Mach-O Universal"
				info.OS = "darwin"
				info.Bits = 64
				for i := 0; i < nArch; i++ {
					off := 8 + i*20
					cpu := order.Uint32(buf[off : off+4])
					arch := machoCPUToArch(cpu)
					if arch != "unknown" {
						info.Arches = append(info.Arches, arch)
					}
				}
				if len(info.Arches) > 0 {
					info.Arch = info.Arches[0]
					info.Detail = "universal: " + strings.Join(info.Arches, ", ")
				}
				return info
			}
		}
	}

	// 5. Hint from extension for .app bundles or .dmg/.exe
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".exe", ".msi":
		info.OS = "windows"
		info.Format = "PE"
	case ".app", ".dmg":
		info.OS = "darwin"
		info.Format = "macOS Bundle"
	case ".appimage":
		info.OS = "linux"
		info.Format = "AppImage"
	}
	return info
}

func machoCPUToArch(cpu uint32) string {
	switch cpu {
	case machoCPUX64:
		return "amd64"
	case machoCPUX86:
		return "386"
	case machoCPUARM64:
		return "arm64"
	case machoCPUARM:
		return "arm"
	default:
		return "unknown"
	}
}
