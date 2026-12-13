package main

// config.go: <confdir>/config.json and, with "csteam" set, the settings of a cs-team data folder (read only).

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type Share struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Mode  string `json:"mode,omitempty"` // files (default, ACL) | read | root
	Snaps bool   `json:"snaps,omitempty"`
}

type Config struct {
	Listen      string   `json:"listen,omitempty"` // default :445
	NoEncrypt   bool     `json:"noEncrypt,omitempty"`
	Name        string   `json:"name,omitempty"`
	Workgroup   string   `json:"workgroup,omitempty"`
	Admins      []string `json:"admins,omitempty"` // user or @group, default root
	Shares      []Share  `json:"shares,omitempty"`
	CSTeam      string   `json:"csteam,omitempty"`      // cs-team data folder (CS_DIR): use its shares, passwords, domain SID
	CSTeamShare string   `json:"csteamShare,omitempty"` // name of the cs-team primary share (CS_SMB_SHARE_NAME), default share
}

var shareName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}$`)

func configPath(dir string) string { return filepath.Join(dir, "config.json") }

func loadConfig(dir string) (Config, error) {
	var c Config
	b, err := os.ReadFile(configPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", configPath(dir), err)
	}
	return c, nil
}

func saveConfig(dir string, c Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(configPath(dir), append(b, '\n'))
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

// csteamSettings: the part of <CS_DIR>/.csteam/system/smb.json used here
type csteamSettings struct {
	NoEncrypt   bool    `json:"noEncrypt"`
	Name        string  `json:"name"`
	Workgroup   string  `json:"workgroup"`
	PrimaryMode string  `json:"primaryMode"`
	SnapsOff    bool    `json:"snapsOff"`
	Shares      []struct {
		Name     string `json:"name"`
		Path     string `json:"path"`
		Mode     string `json:"mode"`
		SnapsOff bool   `json:"snapsOff"`
	} `json:"shares"`
}

// effective: the configuration in use. With csteam, shares and names come from cs-team.
func effective(dir string) (Config, error) {
	c, err := loadConfig(dir)
	if err != nil {
		return c, err
	}
	if c.Listen == "" {
		c.Listen = ":445"
	}
	if len(c.Admins) == 0 {
		c.Admins = []string{"root"}
	}
	for i := range c.Shares {
		if c.Shares[i].Mode == "" {
			c.Shares[i].Mode = "files"
		}
	}
	if c.CSTeam == "" {
		return c, nil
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
		if mode == "files" || mode == "read" || mode == "root" { // no guest, no off
			c.Shares = append(c.Shares, Share{Name: name, Path: path, Mode: mode, Snaps: snaps})
		}
	}
	add(name, c.CSTeam, s.PrimaryMode, !s.SnapsOff)
	for _, x := range s.Shares {
		add(x.Name, x.Path, x.Mode, !x.SnapsOff)
	}
	return c, nil
}

// aclFile: where the ACLs of a share are stored (same places as cs-team)
func aclFile(c Config, sh Share) string {
	if c.CSTeam != "" && strings.EqualFold(filepath.Clean(sh.Path), c.CSTeam) && sh.Path == c.CSTeam {
		return filepath.Join(c.CSTeam, ".csteam", "acl", "@primary.json")
	}
	return filepath.Join(sh.Path, ".csteam", "acl.json")
}