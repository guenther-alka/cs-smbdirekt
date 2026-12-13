//go:build linux

package main

// discovery.go: port check, Windows network discovery (WS-Discovery), macOS Bonjour and Time Machine,
// as in cs-team. Settings: CS_SMB_DISCOVERY, CS_SMB_MACOS, CS_SMB_TIMEMACHINE.

import (
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"cs-smbdirekt/mdns"
	"cs-smbdirekt/smb"
	"cs-smbdirekt/wsd"
)

// portFree: can we listen on addr? If not, name the SMB server that probably holds the port.
func portFree(addr string) error {
	l, err := net.Listen("tcp", addr)
	if err == nil {
		return l.Close()
	}
	var found []string
	all, _ := filepath.Glob("/proc/[0-9]*/comm")
	for _, f := range all {
		b, _ := os.ReadFile(f)
		n := strings.TrimSpace(string(b))
		if filepath.Base(filepath.Dir(f)) == strconv.Itoa(os.Getpid()) {
			continue
		}
		if (n == "smbd" || n == "ksmbd.mountd" || n == "cs-smbdirekt" || n == "cs-team") && !slices.Contains(found, n) {
			found = append(found, n)
		}
	}
	hint := "see: ss -ltnp"
	if len(found) > 0 {
		hint = "running: " + strings.Join(found, ", ") + " (only one SMB server can use the port, stop it first)"
	}
	return fmt.Errorf("port %s is not free: %w; %s", addr, err, hint)
}

type discovery struct {
	wsd     *wsd.Responder
	mdns    *mdns.Responder
	wsdKey  string
	mdnsKey string
}

// sync: start, restart or stop the announcements. An error is logged and does not stop the server.
func (d *discovery) sync(c Config) {
	comp, wg := smb.Names()
	key := comp + "/" + wg
	if d.wsd != nil && (!c.Discovery || key != d.wsdKey) {
		d.wsd.Close()
		d.wsd = nil
	}
	if c.Discovery && d.wsd == nil {
		if r, err := wsd.Start(wsd.Config{Computer: comp, Workgroup: wg}); err != nil {
			log.Print(err)
		} else {
			d.wsd, d.wsdKey = r, key
			log.Printf("Windows network discovery as %s", comp)
		}
	}
	port := 445
	if _, p, err := net.SplitHostPort(c.Listen); err == nil {
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			port = n
		}
	}
	var tm []string
	for _, s := range c.Shares {
		if tmShare(c, s) {
			tm = append(tm, s.Name)
		}
	}
	key = comp + "/" + strings.Join(tm, ",")
	if d.mdns != nil && (!c.MacOS || key != d.mdnsKey) {
		d.mdns.Close()
		d.mdns = nil
	}
	if c.MacOS && d.mdns == nil {
		if r, err := mdns.Start(mdns.Config{Computer: comp, Model: "Xserve", TM: tm, SMBPort: port}); err != nil {
			log.Print(err)
		} else {
			d.mdns, d.mdnsKey = r, key
			log.Printf("Bonjour as %s, Time Machine: %s", comp, orDef(strings.Join(tm, ","), "-"))
		}
	}
}

func (d *discovery) close() {
	if d.wsd != nil {
		d.wsd.Close()
	}
	if d.mdns != nil {
		d.mdns.Close()
	}
}

// tmShare: Time Machine target (needs macOS support and a writable share with login)
func tmShare(c Config, s Share) bool {
	return c.MacOS && (s.Mode == "files" || s.Mode == "root") &&
		slices.ContainsFunc(c.TimeMachine, func(n string) bool { return strings.EqualFold(n, s.Name) })
}