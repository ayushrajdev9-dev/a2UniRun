package binfmt

import (
	"encoding/binary"
	"testing"
)

func TestParseELF(t *testing.T) {
	b := make([]byte, 64)
	copy(b[0:4], []byte{0x7f, 'E', 'L', 'F'})
	b[4] = 2 // 64-bit
	b[5] = 1 // LE
	binary.LittleEndian.PutUint16(b[18:20], 0xb7) // aarch64
	info := ParseBytes("app", b)
	if info.Format != "ELF" || info.OS != "linux" || info.Arch != "arm64" || info.Bits != 64 {
		t.Fatalf("unexpected ELF info: %+v", info)
	}
}

func TestParsePE(t *testing.T) {
	b := make([]byte, 128)
	b[0], b[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(b[60:64], 0x40)
	copy(b[0x40:0x44], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(b[0x44:0x46], 0x8664) // amd64
	info := ParseBytes("app.exe", b)
	if info.Format != "PE" || info.OS != "windows" || info.Arch != "amd64" || info.Bits != 64 {
		t.Fatalf("unexpected PE info: %+v", info)
	}
}

func TestParseMachO64LE(t *testing.T) {
	b := make([]byte, 64)
	binary.BigEndian.PutUint32(b[0:4], machoMagic64LE)
	binary.LittleEndian.PutUint32(b[4:8], machoCPUARM64)
	info := ParseBytes("app-mac", b)
	if info.Format != "Mach-O" || info.OS != "darwin" || info.Arch != "arm64" || info.Bits != 64 {
		t.Fatalf("unexpected Mach-O info: %+v", info)
	}
}

func TestParseMachOUniversal(t *testing.T) {
	b := make([]byte, 64)
	binary.BigEndian.PutUint32(b[0:4], machoFatBE)
	binary.BigEndian.PutUint32(b[4:8], 2)
	binary.BigEndian.PutUint32(b[8:12], machoCPUX64)
	binary.BigEndian.PutUint32(b[28:32], machoCPUARM64)
	info := ParseBytes("universal", b)
	if info.Format != "Mach-O Universal" || len(info.Arches) != 2 || info.Arches[0] != "amd64" || info.Arches[1] != "arm64" {
		t.Fatalf("unexpected Universal Mach-O info: %+v", info)
	}
}
