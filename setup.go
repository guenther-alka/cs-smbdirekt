//go:build linux

package main

// setup.go: asks the important settings on the first start (and with 'cs-smbdirekt setup').

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/term"

	"cs-smbdirekt/smb"
)

var stdin = bufio.NewReader(os.Stdin)

// ask: one line; Enter = default, "-" = empty
func ask(q, def string) string {
	if def != "" {
		fmt.Printf("%s [%s]: ", q, def)
	} else {
		fmt.Printf("%s: ", q)
	}
	s, err := stdin.ReadString('\n')
	if err != nil && strings.TrimSpace(s) == "" {
		fmt.Println()
		os.Exit(1)
	}
	switch s = strings.TrimSpace(s); s {
	case "":
		return def
	case "-":
		return ""
	}
	return s
}

// shareFolder: absolute, shareable folder; created if missing
func shareFolder(p string) (string, error) {
	p, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if p == "/" || smb.InCsteam(p) || strings.ContainsAny(p, "\r\n") {
		return "", errors.New("this folder cannot be shared")
	}
	if err := os.MkdirAll(p, 0o755); err != nil {
		return "", err
	}
	return p, nil
}

func orDef(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// zfsDef: no folder default on ZFS hosts, shares come from sharesmb there
func zfsDef(d string) string {
	if hasZFS() {
		return ""
	}
	return d
}

func setup(file string) error {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("no settings yet (%s): run 'cs-smbdirekt setup' in a terminal", file)
	}
	c, err := loadConfig(file)
	first := errors.Is(err, fs.ErrNotExist)
	if err != nil && !first {
		return err
	}
	fmt.Printf("cs-smbdirekt %s setup -> %s\nEnter = keep the value in [ ], - = empty.\n\n", version, file)

	for {
		c.CSTeam = ask("cs-team data folder (empty = standalone with Linux users)", c.CSTeam)
		if c.CSTeam == "" {
			break
		}
		if fi, err := os.Stat(filepath.Join(c.CSTeam, ".csteam")); err == nil && fi.IsDir() {
			break
		}
		fmt.Println("  no .csteam folder there")
		c.CSTeam = ""
	}
	for {
		c.Listen = ask("listen address", orDef(c.Listen, ":445"))
		err := portFree(c.Listen)
		if err == nil {
			break
		}
		fmt.Printf("  %v\n", err)
		if ask("  use it anyway (e.g. a running cs-smbdirekt)? y/n", "n") == "y" {
			break
		}
	}
	if c.CSTeam != "" {
		fmt.Println("Users, passwords, shares, names and encryption come from cs-team.")
		return saveConfig(file, c)
	}

	enc := "y"
	if c.NoEncrypt {
		enc = "n"
	}
	c.NoEncrypt = ask("encryption y/n", enc) == "n"
	if c.NoEncrypt {
		c.NoSigning = ask("require signing y/n (n = faster, no tamper protection)", map[bool]string{true: "n", false: "y"}[c.NoSigning]) == "n"
	}
	c.RDMA = ask("SMB Direct (RDMA) y/n", map[bool]string{true: "y", false: "n"}[c.RDMA]) == "y"
	if c.RDMA {
		c.RDMAPlain = ask("SMB Direct without signing/encryption (fast, isolated network only) y/n", map[bool]string{true: "y", false: "n"}[c.RDMAPlain]) == "y"
	}
	c.Workgroup = ask("workgroup", orDef(c.Workgroup, "WORKGROUP"))
	c.Admins = strings.FieldsFunc(ask("admins (user or @group, comma separated)", orDef(strings.Join(c.Admins, ","), "root")),
		func(r rune) bool { return r == ',' || r == ' ' })

	c.Discovery = ask("visible in the Windows network y/n", map[bool]string{true: "y", false: "n"}[c.Discovery || first]) == "y"
	c.MacOS = ask("macOS support (Bonjour) y/n", map[bool]string{true: "y", false: "n"}[c.MacOS]) == "y"
	if c.MacOS {
		c.TimeMachine = strings.FieldsFunc(ask("Time Machine shares (names, comma separated, - = none)", strings.Join(c.TimeMachine, ",")),
			func(r rune) bool { return r == ',' || r == ' ' })
	}

	if hasZFS() {
		fmt.Println("ZFS: filesystems with sharesmb=on are shared automatically (zfs set sharesmb=on pool/fs).")
		fmt.Println("Guest: zfs set cs:smbmode=guest pool/fs. The folders below are only for data outside ZFS filesystem roots.")
	}

	// shares: only ask for what is missing, the rest is managed with 'share'
	addShare := func(name, mode, question, def string) {
		for {
			p := ask(question, def)
			if p == "" {
				return
			}
			p, err := shareFolder(p)
			if err != nil {
				fmt.Printf("  %v\n", err)
				continue
			}
			c.Shares = append(c.Shares, Share{Name: name, Mode: mode, Path: p})
			return
		}
	}
	named := func(n string) bool {
		return slices.ContainsFunc(c.Shares, func(s Share) bool { return strings.EqualFold(s.Name, n) })
	}
	if !slices.ContainsFunc(c.Shares, func(s Share) bool { return s.Mode != "guest" }) && !named("data") {
		addShare("data", "files", "folder of the share 'data' (with ACL, - = none)", zfsDef("/srv/smbdirekt"))
	}
	if !slices.ContainsFunc(c.Shares, func(s Share) bool { return s.Mode == "guest" }) && !named("guest") {
		fmt.Println("The account guest (password guest) is always active; it only reaches shares of mode guest.")
		addShare("guest", "guest", "folder of the share 'guest' (- = none)", zfsDef("/srv/smbdirekt-guest"))
	}
	if err := saveConfig(file, c); err != nil {
		return err
	}

	for {
		user := ask("SMB password for which Linux user (empty = done)", "")
		if user == "" {
			break
		}
		if err := setPasswd(file, user, false); err != nil {
			fmt.Printf("  %v\n", err)
			continue
		}
		n, uid, _ := unixUser(user)
		for _, s := range c.Shares { // a share folder of root gets this user as owner, so he can set ACLs
			if s.Mode == "files" && ownerOfRoot(s.Path) && ask(fmt.Sprintf("make %s owner of %s? y/n", n, s.Path), "y") == "y" {
				if err := os.Chown(s.Path, uid, -1); err != nil {
					fmt.Printf("  %v\n", err)
				}
			}
		}
	}
	fmt.Printf("\nsaved: %s\n", file)
	return nil
}