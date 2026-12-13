//go:build linux

// cs-smbdirekt: standalone SMB server for Linux, cloned from the SMB server of cs-team.
// Users and groups come from Linux, ACLs are those of cs-team. SMB Direct (RDMA) follows.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/term"

	"cs-smbdirekt/osacct"
	"cs-smbdirekt/smb"
	"cs-smbdirekt/store"
)

const version = "0.1.0"

const usage = `cs-smbdirekt %s  [-c confdir] command
  serve                                  run the server
  passwd <user>                          set the SMB password of a Linux user (read from stdin)
  passwd -d <user>                       remove it
  share add <name> <path> [files|read|root|guest]
  share del <name>
  share list
  version
`

func main() {
	dir := flag.String("c", "/etc/cs-smbdirekt", "config folder")
	flag.Usage = func() { fmt.Fprintf(os.Stderr, usage, version) }
	flag.Parse()
	a := flag.Args()
	var err error
	switch {
	case len(a) == 1 && a[0] == "serve":
		err = serve(*dir)
	case len(a) == 2 && a[0] == "passwd":
		err = setPasswd(*dir, a[1], false)
	case len(a) == 3 && a[0] == "passwd" && a[1] == "-d":
		err = setPasswd(*dir, a[2], true)
	case len(a) >= 2 && a[0] == "share":
		err = shareCmd(*dir, a[1:])
	case len(a) == 1 && a[0] == "version":
		fmt.Println(version)
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func setPasswd(dir, user string, del bool) error {
	c, err := loadConfig(dir)
	if err != nil {
		return err
	}
	if c.CSTeam != "" {
		return errors.New("csteam is set: passwords are managed by cs-team")
	}
	if strings.EqualFold(user, guestName) {
		return errors.New("guest has the fixed password 'guest' and only reaches shares of mode guest")
	}
	n, _, ok := unixUser(user)
	if !ok {
		return fmt.Errorf("no Linux user %q", user)
	}
	m, err := readPasswd(dir)
	if err != nil {
		return err
	}
	if del {
		delete(m, n)
	} else {
		pw, err := readSecret()
		if err != nil {
			return err
		}
		if len(pw) < 8 {
			return errors.New("password: at least 8 characters")
		}
		m[n] = osacct.NTHash(pw)
	}
	var names []string
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, k := range names {
		fmt.Fprintf(&b, "%s:%s\n", k, m[k])
	}
	return writeFile(passwdPath(dir), []byte(b.String()))
}

// readSecret: twice without echo on a terminal, else one line from stdin
func readSecret() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		s := bufio.NewScanner(os.Stdin)
		s.Scan()
		return strings.TrimRight(s.Text(), "\r\n"), s.Err()
	}
	var v [2]string
	for i, p := range []string{"New SMB password: ", "Again: "} {
		fmt.Fprint(os.Stderr, p)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		v[i] = string(b)
	}
	if v[0] != v[1] {
		return "", errors.New("passwords differ")
	}
	return v[0], nil
}

func shareCmd(dir string, a []string) error {
	if a[0] == "list" {
		c, err := effective(dir)
		if err != nil {
			return err
		}
		for _, s := range c.Shares {
			fmt.Printf("%-16s %-6s %s\n", s.Name, s.Mode, s.Path)
		}
		return nil
	}
	c, err := loadConfig(dir)
	if err != nil {
		return err
	}
	if c.CSTeam != "" {
		return errors.New("csteam is set: shares are managed by cs-team")
	}
	find := func(name string) int {
		for i, s := range c.Shares {
			if strings.EqualFold(s.Name, name) {
				return i
			}
		}
		return -1
	}
	switch {
	case a[0] == "add" && (len(a) == 3 || len(a) == 4):
		s := Share{Name: a[1], Mode: "files"}
		if len(a) == 4 {
			s.Mode = a[3]
		}
		if !shareName.MatchString(s.Name) || find(s.Name) >= 0 {
			return errors.New("invalid or used share name")
		}
		if s.Mode != "files" && s.Mode != "read" && s.Mode != "root" && s.Mode != smb.ShareGuest {
			return errors.New("mode: files, read, root or guest")
		}
		if s.Path, err = filepath.Abs(a[2]); err != nil {
			return err
		}
		fi, err := os.Stat(s.Path)
		if err != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not a folder", s.Path)
		}
		if s.Path == "/" || smb.InCsteam(s.Path) {
			return errors.New("this folder cannot be shared")
		}
		c.Shares = append(c.Shares, s)
	case a[0] == "del" && len(a) == 2:
		i := find(a[1])
		if i < 0 {
			return errors.New("no such share")
		}
		c.Shares = append(c.Shares[:i], c.Shares[i+1:]...)
	default:
		return errors.New("share add <name> <path> [files|read|root|guest] | share del <name> | share list")
	}
	return saveConfig(dir, c)
}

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
func ownCreated(path, user string, isDir bool) {
	_, uid, gids, ok := account4(user)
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

func serve(dir string) error {
	c, err := effective(dir)
	if err != nil {
		return err
	}
	if len(c.Shares) == 0 {
		return errors.New("no share: cs-smbdirekt share add <name> <path>")
	}
	var st store.Store
	if c.CSTeam != "" {
		fs, err := store.NewFS(filepath.Join(c.CSTeam, ".csteam"))
		if err != nil {
			return err
		}
		st = store.ReadOnly(fs)
	} else {
		if st, err = store.NewFS(filepath.Join(dir, "data")); err != nil {
			return err
		}
	}
	if _, err := smb.DomainSID(context.Background(), st); err != nil {
		return fmt.Errorf("domain SID: %w", err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.MkdirAll(empty, 0o700); err != nil {
		return err
	}

	srv := smb.NewServer()
	srv.ShareName, srv.ShareRoot = "_none", empty // all real shares are set below
	srv.SetPrimaryMode(smb.ShareOff)
	srv.Encrypt = !c.NoEncrypt
	srv.Store = st
	var guests atomic.Bool // the account guest exists only while there is a guest share
	srv.NTHashOf = ntHashOf(dir, c.CSTeam, guests.Load)
	srv.UserInfo = userToken
	srv.LookupName = lookupName
	srv.LookupID = lookupID
	srv.ListAccounts = func(context.Context) (users, groups []smb.Account) {
		for n, id := range listIDs("passwd") {
			users = append(users, smb.Account{Name: n, ID: id})
		}
		for n, id := range listIDs("group") {
			groups = append(groups, smb.Account{Name: n, ID: id})
		}
		sort.Slice(users, func(i, j int) bool { return users[i].Name < users[j].Name })
		sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
		return
	}
	var admins []string
	srv.OnCreate = ownCreated
	if c.CSTeam == "" {
		srv.RootOwner = rootOwner(st)
	}
	admins = c.Admins
	srv.IsAdmin = func(n string) bool { return isAdmin(admins, n) }

	acls := map[string]smb.AclBackend{}
	apply := func(c Config) {
		smb.SetOptions(smb.Options{Workgroup: c.Workgroup, Computer: c.Name, Trace: os.Getenv("CS_SMB_TRACE") == "1"})
		var l []*smb.Share
		guests.Store(slices.ContainsFunc(c.Shares, func(x Share) bool { return x.Mode == smb.ShareGuest }))
		for _, x := range c.Shares {
			if fi, err := os.Stat(x.Path); err != nil || !fi.IsDir() {
				log.Printf("share %s skipped: %s is not a folder", x.Name, x.Path)
				continue
			}
			sh := &smb.Share{Name: x.Name, Root: x.Path, Mode: x.Mode, Snaps: x.Snaps}
			if x.Mode == smb.ShareFiles {
				f := aclFile(c, x)
				if acls[f] == nil {
					acls[f] = smb.NewJSONAclStore(f)
				}
				sh.Acl = acls[f]
			}
			l = append(l, sh)
			log.Printf("share %s (%s) %s", x.Name, x.Mode, x.Path)
		}
		srv.SetShares(l)
	}
	apply(c)
	if err := srv.Start(c.Listen); err != nil {
		return fmt.Errorf("listen %s: %w (is another SMB server running?)", c.Listen, err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve() }()
	log.Printf("cs-smbdirekt %s listening on %s, encryption %v", version, c.Listen, srv.Encrypt)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	last, _ := json.Marshal(c)
	tick := time.NewTicker(5 * time.Second)
	for {
		select {
		case err := <-served:
			smb.FlushAclStores()
			return err
		case <-sig:
			srv.Close()
			smb.FlushAclStores()
			return nil
		case <-tick.C:
			n, err := effective(dir)
			if err != nil {
				continue
			}
			if b, _ := json.Marshal(n); string(b) != string(last) {
				last = b
				if n.Listen != c.Listen || n.NoEncrypt != c.NoEncrypt || n.CSTeam != c.CSTeam {
					log.Print("listen, encryption or csteam changed: restart needed")
					n.Listen, n.NoEncrypt, n.CSTeam = c.Listen, c.NoEncrypt, c.CSTeam
				}
				admins = n.Admins
				apply(n)
			}
		}
	}
}