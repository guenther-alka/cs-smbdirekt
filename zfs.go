package main

// zfs.go: shares from the ZFS property sharesmb (as cs-team does, smbzfsshare.go). ZFS is the source of
// truth, nothing is stored. Name: name=X or the dataset name with _ for /. Mode: cs:smbmode
// (files | read | root | guest | off), else guestok=true or ro in sharesmb (illumos syntax; OpenZFS on
// Linux only accepts on/off there), else files.

import (
	"context"
	"log"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

type zfsFS struct{ Name, Mount, ShareSMB, CsMode, Mounted string }

func hasZFS() bool {
	_, err := exec.LookPath("zfs")
	return err == nil
}

// zfsList: all mounted filesystems
func zfsList() ([]zfsFS, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "zfs", "list", "-H", "-t", "filesystem", "-o", "name,mountpoint,sharesmb,cs:smbmode,mounted").Output()
	if err != nil {
		return nil, err
	}
	var l []zfsFS
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, "\t")
		if len(f) == 5 && f[4] == "yes" && strings.HasPrefix(f[1], "/") {
			l = append(l, zfsFS{f[0], f[1], f[2], f[3], f[4]})
		}
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name }) // parents first
	return l, nil
}

// zfsShare: guestOnly = simple mode: sharesmb alone decides, every share is a guest share (ro = read only,
// cs:smbmode only "off" and "read" count, guestok is not needed)
func zfsShare(z zfsFS, guestOnly bool) (Share, bool) {
	v := strings.TrimSpace(z.ShareSMB)
	if v == "" || v == "-" || strings.EqualFold(v, "off") {
		return Share{}, false
	}
	s := Share{Name: strings.ReplaceAll(z.Name, "/", "_"), Mode: "files", Path: z.Mount, Snaps: true}
	if guestOnly {
		s.Mode = "guest"
	}
	if !strings.ContainsAny(v, "=,") && !strings.EqualFold(v, "on") {
		s.Name = v
	}
	for _, o := range strings.Split(v, ",") {
		o = strings.TrimSpace(o)
		switch {
		case strings.HasPrefix(o, "name="):
			s.Name = o[5:]
		case strings.EqualFold(o, "guestok=true") && s.Mode != "read":
			s.Mode = "guest"
		case o == "ro" || o == "ro=*":
			s.Mode = "read"
		}
	}
	switch m := strings.TrimSpace(z.CsMode); {
	case m == "off":
		return Share{}, false
	case guestOnly:
		if m == "read" {
			s.Mode = "read"
		}
	case validMode(m):
		s.Mode = m
	}
	return s, true
}

func inside(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

var zfsSkipped sync.Map // reason already logged

// addZFS: append the shares of sharesmb. A SHARE line on a ZFS mountpoint is replaced by the property.
// As in cs-team, shares with ACL (files) must not overlap another share.
func addZFS(shares []Share, fsl []zfsFS, guestOnly bool) []Share {
	mounts := map[string]bool{}
	for _, z := range fsl {
		mounts[z.Mount] = true
	}
	var out []Share
	for _, s := range shares {
		if !mounts[s.Path] {
			out = append(out, s)
		}
	}
	for _, z := range fsl {
		s, ok := zfsShare(z, guestOnly)
		if !ok {
			continue
		}
		why := ""
		if !shareName.MatchString(s.Name) {
			why = "invalid share name " + s.Name
		}
		for _, x := range out {
			switch {
			case strings.EqualFold(x.Name, s.Name):
				why = "share name " + s.Name + " already used"
			case (x.Mode == "files" || s.Mode == "files") && (inside(s.Path, x.Path) || inside(x.Path, s.Path)):
				why = "overlaps share " + x.Name
			}
		}
		if why != "" {
			if _, seen := zfsSkipped.LoadOrStore(z.Name+why, true); !seen {
				log.Printf("zfs %s (sharesmb) not shared: %s", z.Name, why)
			}
			continue
		}
		out = append(out, s)
	}
	return out
}
