package main

// config.go: cs-smbdirekt.cfg (KEY=VALUE, # comments) next to the program, like team.cfg of cs-team.
// With CSTEAM_DIR set, shares and names come from the cs-team data folder (read only).

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

type Share struct {
	Name  string
	Mode  string // guest (default) | read | root | files (ACL, only with CSTEAM_DIR: needs cs-team users)
	Path  string
	Snaps bool
}

type Config struct {
	Listen      string   // CS_SMB_LISTEN, default :445
	NoEncrypt   bool     // CS_SMB_ENCRYPT=0
	NoSigning   bool     // CS_SMB_SIGNING=0: TCP clients need not sign
	Name        string   // CS_SMB_NAME
	Workgroup   string   // CS_SMB_WORKGROUP
	Data        string   // CS_SMB_DATA: passwords and domain SID, default ./cs-smbdirekt.data
	CSTeam      string   // CSTEAM_DIR: cs-team data folder (CS_DIR)
	CSTeamShare string   // CSTEAM_SHARE: name of the cs-team primary share, default share
	Shares      []Share  // SHARE=name,mode,path (repeated)
	Discovery   bool     // CS_SMB_DISCOVERY=1: Windows network discovery (WS-Discovery)
	MacOS       bool     // CS_SMB_MACOS=1: Bonjour and Apple extensions
	TimeMachine []string // CS_SMB_TIMEMACHINE: share names offered as Time Machine target
	RDMA        bool     // CS_SMB_RDMA=1: SMB Direct; without the key: on under Linux (effective), startup diagnosis says why not
	RDMASet     bool     // CS_SMB_RDMA is in the file
	GuestOnly   bool     // CS_SMB_GUESTONLY=1: simple mode, sharesmb=on shares as guest (no cs:smbmode/guestok needed)
	RDMAListen  string   // CS_SMB_RDMA_LISTEN, default :5445 (iWARP)
	RDMAPlain   bool     // CS_SMB_RDMA_PLAIN=1: SMB Direct without signing/encryption (RDMA read/write)
}

const dataDefault = "./cs-smbdirekt.data"

var shareName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}$`)

// defaultCfg: cs-smbdirekt.cfg in the folder of the program
func defaultCfg() string {
	p, err := os.Executable()
	if err != nil {
		return "cs-smbdirekt.cfg"
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return filepath.Join(filepath.Dir(p), "cs-smbdirekt.cfg")
}

func validMode(m string) bool { return m == "files" || m == "read" || m == "root" || m == "guest" }

// loadConfig: the file as written (no defaults); a missing file gives os.ErrNotExist
func loadConfig(file string) (Config, error) {
	var c Config
	b, err := os.ReadFile(file)
	if err != nil {
		return c, err
	}
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		bad := !ok
		switch k {
		case "CS_SMB_LISTEN":
			c.Listen = v
		case "CS_SMB_ENCRYPT":
			c.NoEncrypt = v == "0"
		case "CS_SMB_SIGNING":
			c.NoSigning = v == "0"
		case "CS_SMB_NAME":
			c.Name = v
		case "CS_SMB_WORKGROUP":
			c.Workgroup = v
		case "CS_SMB_ADMINS": // no longer used, still accepted in old files
		case "CS_SMB_DATA":
			c.Data = v
		case "CSTEAM_DIR":
			c.CSTeam = v
		case "CSTEAM_SHARE":
			c.CSTeamShare = v
		case "CS_SMB_DISCOVERY":
			c.Discovery = v == "1"
		case "CS_SMB_MACOS":
			c.MacOS = v == "1"
		case "CS_SMB_TIMEMACHINE":
			c.TimeMachine = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
		case "CS_SMB_RDMA":
			c.RDMA, c.RDMASet = v == "1", true
		case "CS_SMB_RDMA_PLAIN":
			c.RDMAPlain = v == "1"
		case "CS_SMB_GUESTONLY":
			c.GuestOnly = v == "1"
		case "CS_SMB_RDMA_LISTEN":
			c.RDMAListen = v
		case "SHARE":
			f := strings.SplitN(v, ",", 3)
			if len(f) != 3 || !shareName.MatchString(f[0]) || !validMode(f[1]) || f[2] == "" {
				bad = true
				break
			}
			c.Shares = append(c.Shares, Share{Name: f[0], Mode: f[1], Path: f[2], Snaps: true}) // previous versions from .zfs/snapshot, as in cs-team
		default:
			bad = true
		}
		if bad {
			return c, fmt.Errorf("%s line %d: not understood: %s", file, i+1, line)
		}
	}
	return c, nil
}

func saveConfig(file string, c Config) error {
	var b strings.Builder
	enc := "1"
	if c.NoEncrypt {
		enc = "0"
	}
	b.WriteString("# cs-smbdirekt settings. Change with 'cs-smbdirekt setup' / 'share', or edit this file.\n")
	for _, kv := range [][2]string{
		{"CS_SMB_LISTEN", c.Listen}, {"CS_SMB_ENCRYPT", enc}, {"CS_SMB_NAME", c.Name},
		{"CS_SMB_WORKGROUP", c.Workgroup},
		{"CS_SMB_DATA", c.Data}, {"CSTEAM_DIR", c.CSTeam}, {"CSTEAM_SHARE", c.CSTeamShare},
	} {
		fmt.Fprintf(&b, "%s=%s\n", kv[0], kv[1])
	}
	onOff := map[bool]string{true: "1", false: "0"}
	b.WriteString("# 0 = TCP clients need not sign: faster, but no protection against tampering\n")
	fmt.Fprintf(&b, "CS_SMB_SIGNING=%s\n", onOff[!c.NoSigning])
	b.WriteString("# 1 = on: Windows network discovery, macOS (Bonjour); Time Machine = share names\n")
	fmt.Fprintf(&b, "CS_SMB_DISCOVERY=%s\nCS_SMB_MACOS=%s\nCS_SMB_TIMEMACHINE=%s\n", onOff[c.Discovery], onOff[c.MacOS], strings.Join(c.TimeMachine, ","))
	b.WriteString("# SMB Direct (RDMA), 1 = on\n")
	fmt.Fprintf(&b, "CS_SMB_RDMA=%s\nCS_SMB_RDMA_LISTEN=%s\n", onOff[c.RDMA], c.RDMAListen)
	b.WriteString("# 1 = SMB Direct without signing and encryption: fast, only for isolated storage networks\n")
	fmt.Fprintf(&b, "CS_SMB_RDMA_PLAIN=%s\n", onOff[c.RDMAPlain])
	b.WriteString("# 1 = simple mode: every ZFS filesystem with sharesmb=on is a guest share (ro = read only)\n")
	fmt.Fprintf(&b, "CS_SMB_GUESTONLY=%s\n", onOff[c.GuestOnly])
	b.WriteString("# shares: SHARE=name,mode,path   mode: files (ACL), read, root, guest\n")
	for _, s := range c.Shares {
		fmt.Fprintf(&b, "SHARE=%s,%s,%s\n", s.Name, s.Mode, s.Path)
	}
	return writeFile(file, []byte(b.String()))
}

// writeFile: atomic, readable by root only
func writeFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// dataDir: CS_SMB_DATA, relative paths count from the folder of the cfg file
func dataDir(file string, c Config) string {
	d := c.Data
	if d == "" {
		d = dataDefault
	}
	if !filepath.IsAbs(d) {
		d = filepath.Join(filepath.Dir(file), d)
	}
	if a, err := filepath.Abs(d); err == nil {
		return a
	}
	return d
}

// csteamSettings: the part of <CS_DIR>/.csteam/system/smb.json used here
type csteamSettings struct {
	NoEncrypt   bool   `json:"noEncrypt"`
	Name        string `json:"name"`
	Workgroup   string `json:"workgroup"`
	PrimaryMode string `json:"primaryMode"`
	SnapsOff    bool   `json:"snapsOff"`
	ZFSOff      bool   `json:"zfsOff"`
	Shares      []struct {
		Name     string `json:"name"`
		Path     string `json:"path"`
		Mode     string `json:"mode"`
		SnapsOff bool   `json:"snapsOff"`
	} `json:"shares"`
}

// effective: the configuration in use. With CSTEAM_DIR, shares and names come from cs-team.
func effective(file string) (Config, error) {
	c, err := loadConfig(file)
	if err != nil {
		return c, err
	}
	if c.Listen == "" {
		c.Listen = ":445"
	}
	if !c.RDMASet && runtime.GOOS == "linux" { // direct=yes without setting; a host without RDMA just logs "smb-direct: aus (Grund)"
		c.RDMA = true
	}
	c.Data = dataDir(file, c)
	if c.CSTeam == "" {
		return withZFS(c)
	}
	if c.CSTeam, err = filepath.Abs(c.CSTeam); err != nil {
		return c, err
	}
	var s csteamSettings
	b, err := os.ReadFile(filepath.Join(c.CSTeam, ".csteam", "system", "smb.json"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return c, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &s); err != nil {
			return c, fmt.Errorf("cs-team smb.json: %w", err)
		}
	}
	c.NoEncrypt, c.Name, c.Workgroup = s.NoEncrypt, s.Name, s.Workgroup
	name := c.CSTeamShare
	if name == "" {
		name = "share"
	}
	c.Shares = nil
	add := func(name, path, mode string, snaps bool) {
		if mode == "" {
			mode = "files"
		}
		if validMode(mode) { // not off
			c.Shares = append(c.Shares, Share{Name: name, Path: path, Mode: mode, Snaps: snaps})
		}
	}
	add(name, c.CSTeam, s.PrimaryMode, !s.SnapsOff)
	for _, x := range s.Shares {
		add(x.Name, x.Path, x.Mode, !x.SnapsOff)
	}
	if s.ZFSOff {
		return c, nil
	}
	return withZFS(c)
}

// withZFS: plus the shares of the ZFS property sharesmb
func withZFS(c Config) (Config, error) {
	if !hasZFS() {
		return c, nil
	}
	fsl, err := zfsList()
	if err != nil {
		return c, fmt.Errorf("zfs list: %w", err)
	}
	c.Shares = addZFS(c.Shares, fsl, c.GuestOnly)
	return c, nil
}

// aclFile: where the ACLs of a share are stored (same places as cs-team)
func aclFile(c Config, sh Share) string {
	if c.CSTeam != "" && filepath.Clean(sh.Path) == c.CSTeam {
		return filepath.Join(c.CSTeam, ".csteam", "acl", "@primary.json")
	}
	return filepath.Join(sh.Path, ".csteam", "acl.json")
}
