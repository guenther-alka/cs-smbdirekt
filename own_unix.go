//go:build !windows

package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"cs-smbdirekt/smb"
	"cs-smbdirekt/store"
)

// own_unix.go: owner of share folders and of new files come from the Unix owner.

// rootOwner: owner and group of the share folder become the default ACL of a share without ACL file
func rootOwner(st store.Store) func(string) (string, string, bool) {
	return func(root string) (string, string, bool) {
		var s syscall.Stat_t
		if syscall.Stat(root, &s) != nil {
			return "", "", false
		}
		dom, err := smb.DomainSID(context.Background(), st)
		if err != nil {
			return "", "", false
		}
		return smb.UserSID(dom, int(s.Uid)), smb.GroupSID(dom, int(s.Gid)), true
	}
}

// ownCreated: new files and folders belong to the logged in user and his primary group
func ownCreated(ac accounts, path, user string, isDir bool) {
	_, uid, gids, ok := ac.Token(user)
	if !ok || len(gids) == 0 {
		return
	}
	mode := os.FileMode(0o640)
	if isDir {
		mode = 0o750
	}
	if strings.EqualFold(user, guestName) { // open to everybody anyway
		mode |= 0o004
		if isDir {
			mode |= 0o001
		}
	}
	gid := gids[0]
	if fi, err := os.Stat(filepath.Dir(path)); err == nil && fi.Mode()&os.ModeSetgid != 0 {
		gid = -1 // setgid folder: keep the group of the folder
		if isDir {
			mode |= os.ModeSetgid
		}
	}
	if err := os.Lchown(path, uid, gid); err != nil {
		log.Printf("chown %s: %v", path, err)
		return
	}
	if err := os.Chmod(path, mode); err != nil {
		log.Printf("chmod %s: %v", path, err)
	}
}
