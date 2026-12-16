// cs-smbdirekt: standalone SMB server for Linux and Windows, cloned from the SMB server of cs-team.
// ARCHIVED: the maintained version is part of cs-team (github.com/guenther-alka/cs-team). Standalone only the account guest exists.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	"cs-smbdirekt/safe"
	"cs-smbdirekt/smb"
	"cs-smbdirekt/store"
)

const version = "0.85.2"

const usage = `cs-smbdirekt %s  [-c file.cfg] [command]
  (no command)                           run the server; first start: setup
  setup                                  change the settings
  serve                                  run the server
  share add <name> <path> [guest|read|root|files]    default: guest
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
		s := Share{Name: a[1], Mode: "guest"}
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
	srv.GuestRead = c.GuestOnly
	srv.Store = st
	var src accounts = noAccounts{}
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
	log.Printf("smb server:  ok (tcp %s)", c.Listen)
	if !c.RDMA {
		log.Printf("smb-direct:  aus (direct=off in Konfiguration)")
	} else if why, found := directCheck(); why != "" {
		log.Printf("smb-direct:  aus (%s)", why)
	} else {
		addr := orDef(c.RDMAListen, ":5445")
		if ln, err := listenDirect(addr); err != nil {
			log.Printf("smb-direct:  aus (%v)", err)
		} else {
			log.Printf("smb-direct:  ok (%s, %s)", found, addr)
			srv.RDMACapable = directCapable
			defer ln.Close()
			go func() {
				defer safe.Recover("smb direct listener")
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
				apply(n)
				disc.sync(n)
			}
		}
	}
}
