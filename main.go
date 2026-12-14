//go:build linux

// cs-smbdirekt: standalone SMB server for Linux, cloned from the SMB server of cs-team.
// Users and groups come from Linux or cs-team, ACLs are those of cs-team. SMB Direct (RDMA) follows.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"runtime/debug"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"cs-smbdirekt/osacct"
	"cs-smbdirekt/smb"
	"cs-smbdirekt/store"
)

const version = "0.85.2"

const usage = `cs-smbdirekt %s  [-c file.cfg] [command]
  (no command)                           run the server; first start: setup
  setup                                  change the settings
  serve                                  run the server
  passwd <user>                          set the SMB password of a Linux user (read from stdin)
  passwd -d <user>                       remove it
  share add <name> <path> [files|read|root|guest]
  share del <name>
  share list
  version
Settings: cs-smbdirekt.cfg next to the program.
`

func main() {
	// Weniger Aufraeumarbeit des Speichers (grosse Puffer je Anfrage): gemessen bis 50 % mehr Durchsatz.
	// Die Umgebungsvariable GOGC geht vor.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(400)
	}
	file := flag.String("c", defaultCfg(), "settings file")
	flag.Usage = func() { fmt.Fprintf(os.Stderr, usage, version) }
	flag.Parse()
	a := flag.Args()
	var err error
	switch {
	case len(a) == 0:
		if _, e := os.Stat(*file); errors.Is(e, fs.ErrNotExist) {
			if err = setup(*file); err != nil {
				break
			}
		}
		err = serve(*file)
	case len(a) == 1 && a[0] == "setup":
		err = setup(*file)
	case len(a) == 1 && a[0] == "serve":
		err = serve(*file)
	case len(a) == 2 && a[0] == "passwd":
		err = setPasswd(*file, a[1], false)
	case len(a) == 3 && a[0] == "passwd" && a[1] == "-d":
		err = setPasswd(*file, a[2], true)
	case len(a) >= 2 && a[0] == "share":
		err = shareCmd(*file, a[1:])
	case len(a) == 1 && a[0] == "version":
		fmt.Println(version)
	default:
		flag.Usage()
		os.Exit(2)
	}
	if errors.Is(err, fs.ErrNotExist) {
		err = fmt.Errorf("%w (first run 'cs-smbdirekt setup')", err)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func setPasswd(file, user string, del bool) error {
	c, err := loadConfig(file)
	if err != nil {
		return err
	}
	if c.CSTeam != "" {
		return errors.New("CSTEAM_DIR is set: passwords are managed by cs-team")
	}
	if strings.EqualFold(user, guestName) {
		return errors.New("guest has the fixed password 'guest' and only reaches shares of mode guest")
	}
	n, _, ok := unixUser(user)
	if !ok {
		return fmt.Errorf("no Linux user %q", user)
	}
	dir := dataDir(file, c)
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

func shareCmd(file string, a []string) error {
	if a[0] == "list" {
		c, err := effective(file)
		if err != nil {
			return err
		}
		for _, s := range c.Shares {
			fmt.Printf("%-16s %-6s %s\n", s.Name, s.Mode, s.Path)
		}
		return nil
	}
	c, err := loadConfig(file)
	if err != nil {
		return err
	}
	if c.CSTeam != "" {
		return errors.New("CSTEAM_DIR is set: shares are managed by cs-team")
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
		if !validMode(s.Mode) {
			return errors.New("mode: files, read, root or guest")
		}
		if fi, err := os.Stat(a[2]); err != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not a folder", a[2])
		}
		if s.Path, err = shareFolder(a[2]); err != nil {
			return err
		}
		if hasZFS() {
			fsl, err := zfsList()
			if err != nil {
				return err
			}
			for _, z := range fsl {
				if z.Mount == s.Path {
					return fmt.Errorf("%s is a ZFS filesystem, share it with: zfs set sharesmb=on %s   (guest: zfs set cs:smbmode=guest %s)", s.Path, z.Name, z.Name)
				}
			}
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
	return saveConfig(file, c)
}

func ownerOfRoot(path string) bool {
	var s syscall.Stat_t
	return syscall.Stat(path, &s) == nil && s.Uid == 0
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

func serve(file string) error {
	c, err := effective(file)
	if err != nil {
		return err
	}
	if len(c.Shares) == 0 && !hasZFS() {
		return errors.New("no share: cs-smbdirekt share add <name> <path>")
	}
	var st store.Store
	if c.CSTeam != "" {
		fsys, err := store.NewFS(filepath.Join(c.CSTeam, ".csteam"))
		if err != nil {
			return err
		}
		st = store.ReadOnly(fsys)
	} else {
		if st, err = store.NewFS(filepath.Join(c.Data, "data")); err != nil {
			return err
		}
	}
	if _, err := smb.DomainSID(context.Background(), st); err != nil {
		return fmt.Errorf("domain SID: %w", err)
	}
	empty := filepath.Join(c.Data, "empty")
	if err := os.MkdirAll(empty, 0o700); err != nil {
		return err
	}

	srv := smb.NewServer()
	srv.ShareName, srv.ShareRoot = "_none", empty // all real shares are set below
	srv.SetPrimaryMode(smb.ShareOff)
	srv.Encrypt = !c.NoEncrypt
	srv.NoSigning = c.NoSigning
	srv.Store = st
	var admins []string
	var src accounts = linuxAccounts{c.Data, func() []string { return admins }}
	if c.CSTeam != "" {
		src = &csteamAccounts{dir: c.CSTeam}
	}
	ac := withGuest{src}
	srv.NTHashOf = func(_ context.Context, n string) (string, bool) { return ac.NTHash(n) }
	srv.UserInfo = func(_ context.Context, n string) (int, []int, bool) {
		_, uid, gids, ok := ac.Token(n)
		return uid, gids, ok
	}
	srv.LookupName = ac.LookupName
	srv.LookupID = ac.LookupID
	srv.ListAccounts = func(context.Context) (users, groups []smb.Account) {
		us, gs := ac.List()
		for n, id := range us {
			users = append(users, smb.Account{Name: n, ID: id})
		}
		for n, id := range gs {
			groups = append(groups, smb.Account{Name: n, ID: id})
		}
		sort.Slice(users, func(i, j int) bool { return users[i].Name < users[j].Name })
		sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
		return
	}
	srv.OnCreate = func(path, user string, isDir bool) { ownCreated(ac, path, user, isDir) }
	if c.CSTeam == "" {
		srv.RootOwner = rootOwner(st)
	}
	admins = c.Admins
	srv.IsAdmin = ac.IsAdmin

	acls := map[string]smb.AclBackend{}
	apply := func(c Config) {
		smb.SetOptions(smb.Options{Workgroup: c.Workgroup, Computer: c.Name, Trace: os.Getenv("CS_SMB_TRACE") == "1"})
		var l []*smb.Share
		for _, x := range c.Shares {
			if fi, err := os.Stat(x.Path); err != nil || !fi.IsDir() {
				log.Printf("share %s skipped: %s is not a folder", x.Name, x.Path)
				continue
			}
			sh := &smb.Share{Name: x.Name, Root: x.Path, Mode: x.Mode, Snaps: x.Snaps, TM: tmShare(c, x)}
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
		srv.SetMac(c.MacOS, "Xserve", c.MacOS && len(c.TimeMachine) > 0)
	}
	if err := portFree(c.Listen); err != nil {
		return err
	}
	srv.RDMAPlain = c.RDMAPlain
	apply(c)
	if err := srv.Start(c.Listen); err != nil {
		return fmt.Errorf("listen %s: %w", c.Listen, err)
	}
	if c.RDMA {
		addr := orDef(c.RDMAListen, ":5445")
		if ln, err := listenDirect(addr); err != nil {
			log.Printf("SMB Direct not started: %v", err)
		} else {
			log.Printf("SMB Direct listening on %s", addr)
			srv.RDMACapable = directCapable
			defer ln.Close()
			go func() {
				if err := srv.ServeListener(ln); err != nil && !errors.Is(err, net.ErrClosed) {
					log.Printf("smb direct: %v", err)
				}
			}()
		}
	}
	var disc discovery
	disc.sync(c)
	defer disc.close() // sends Bye
	served := make(chan error, 1)
	go func() { served <- srv.Serve() }()
	log.Printf("cs-smbdirekt %s listening on %s, encryption %v, signing required %v", version, c.Listen, srv.Encrypt, !srv.NoSigning)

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
			n, err := effective(file)
			if err != nil {
				continue
			}
			if b, _ := json.Marshal(n); string(b) != string(last) {
				last = b
				if n.Listen != c.Listen || n.NoEncrypt != c.NoEncrypt || n.NoSigning != c.NoSigning || n.CSTeam != c.CSTeam || n.Data != c.Data {
					log.Print("listen, encryption, signing, data or cs-team folder changed: restart needed")
					n.Listen, n.NoEncrypt, n.NoSigning, n.CSTeam, n.Data = c.Listen, c.NoEncrypt, c.NoSigning, c.CSTeam, c.Data
				}
				admins = n.Admins
				apply(n)
				disc.sync(n)
			}
		}
	}
}