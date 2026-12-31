package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/ayushrajdev9-dev/a2UniRun/internal/binfmt"
	"github.com/ayushrajdev9-dev/a2UniRun/internal/host"
	"github.com/ayushrajdev9-dev/a2UniRun/internal/mcp"
	"github.com/ayushrajdev9-dev/a2UniRun/internal/planner"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "doctor":
		err = cmdDoctor(args)
	case "inspect":
		err = cmdInspect(args)
	case "plan":
		err = cmdPlan(args)
	case "run":
		err = cmdRun(args)
	case "matrix":
		err = cmdMatrix(args)
	case "mcp":
		err = mcp.Serve(os.Stdin, os.Stdout)
	case "version", "-v", "--version":
		fmt.Println("a2UniRun", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "a2unirun: unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "a2unirun: error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`a2UniRun — Universal cross-OS & cross-arch binary inspector, planner, and runner

Usage:
  a2unirun doctor  [--json]                 Detect host OS, arch, KVM/HVF/WHPX, and installed backends
  a2unirun inspect <file> [--json]          Parse ELF, PE, Mach-O, or Fat Universal header bytes
  a2unirun plan    <file> [-- <args...>]    Show chosen backend & command without running
  a2unirun run     <file> [-- <args...>]    Execute binary via the best available local backend
  a2unirun matrix  [--json]                 Show 6x6 Linux/macOS/Windows x amd64/arm64 route matrix
  a2unirun mcp                              Start stdio JSON-RPC 2.0 MCP server
  a2unirun version
`)
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	prof := host.Probe()
	if *asJSON {
		return printJSON(prof)
	}
	fmt.Printf("Host:   %s/%s (%d CPUs)\n", prof.OS, prof.Arch, prof.NumCPU)
	fmt.Printf("Accel:  KVM=%v  HVF=%v  WHPX=%v\n", prof.KVM, prof.HVF, prof.WHPX)
	if len(prof.Backends) == 0 {
		fmt.Println("Backends: none detected on PATH")
		return nil
	}
	keys := make([]string, 0, len(prof.Backends))
	for k := range prof.Backends {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Println("Backends:")
	for _, k := range keys {
		fmt.Printf("  %-22s %s\n", k, prof.Backends[k])
	}
	return nil
}

func cmdInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: a2unirun inspect <file>")
	}
	info, err := binfmt.Detect(fs.Arg(0))
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(info)
	}
	fmt.Printf("File:   %s\n", info.Path)
	fmt.Printf("Format: %s (%d-bit)\n", info.Format, info.Bits)
	fmt.Printf("Target: %s/%s\n", info.OS, info.Arch)
	if info.Detail != "" {
		fmt.Printf("Detail: %s\n", info.Detail)
	}
	return nil
}

func cmdPlan(args []string) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: a2unirun plan <file> [-- <args...>]")
	}
	target, err := binfmt.Detect(fs.Arg(0))
	if err != nil {
		return err
	}
	plan := planner.BuildPlan(host.Probe(), target, fs.Args()[1:])
	if *asJSON {
		return printJSON(plan)
	}
	printPlan(plan)
	return nil
}

func cmdRun(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: a2unirun run <file> [-- <args...>]")
	}
	binPath := args[0]
	var binArgs []string
	if len(args) > 1 {
		if args[1] == "--" {
			binArgs = args[2:]
		} else {
			binArgs = args[1:]
		}
	}
	target, err := binfmt.Detect(binPath)
	if err != nil {
		return err
	}
	plan := planner.BuildPlan(host.Probe(), target, binArgs)
	if !plan.Ready || len(plan.Command) == 0 {
		printPlan(plan)
		return fmt.Errorf("backend %q is not installed or unavailable", plan.Backend)
	}
	cmd := exec.Command(plan.Command[0], plan.Command[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func cmdMatrix(args []string) error {
	fs := flag.NewFlagSet("matrix", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rows := planner.Matrix()
	if *asJSON {
		return printJSON(rows)
	}
	fmt.Printf("%-14s -> %-14s  %-12s  %-12s  %s\n", "HOST", "TARGET", "BACKEND", "MODE", "NOTE")
	for _, r := range rows {
		fmt.Printf("%-14s -> %-14s  %-12s  %-12s  %s\n", r.Host, r.Target, r.Best, r.Mode, r.Notes)
	}
	return nil
}

func printPlan(p planner.Plan) {
	fmt.Printf("Target:   %s/%s (%s)\n", p.Target.OS, p.Target.Arch, p.Target.Format)
	fmt.Printf("Host:     %s/%s\n", p.HostOS, p.HostArch)
	fmt.Printf("Backend:  %s (%s)  ready=%v\n", p.Backend, p.Strategy, p.Ready)
	fmt.Printf("Reason:   %s\n", p.Reason)
	if len(p.Command) > 0 {
		fmt.Printf("Command:  %s\n", strings.Join(p.Command, " "))
	}
	if !p.Ready && p.InstallCmd != "" {
		fmt.Printf("Install:  %s\n", p.InstallCmd)
	}
	for _, n := range p.Notes {
		fmt.Printf("Note:     %s\n", n)
	}
}

func printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}
