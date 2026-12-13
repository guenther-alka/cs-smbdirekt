package main

// identity.go: users and groups come from Linux (NSS via getent/id, so local accounts and LDAP/sssd work
// alike). NTLM needs an NT hash, which Linux does not have: it is kept in <confdir>/passwd (standalone)
// or read from cs-team's users.json (read only).

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"cs-smbdirekt/osacct"
)

var validName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@ -]{0,63}\$?$`)

const (
	minID    = 1000 // accounts listed in the Windows "select users" dialog
	nobodyID = 65534
	cacheTTL = 15 * time.Second
)

type cached struct {
	out string
	ok  bool
	t   time.Time
}

var (
	nssMu    sync.Mutex
	nssCache = map[string]cached{}
)

// nss runs getent/id without a shell; results are cached for a few seconds.
func nss(name string, args ...string) (string, bool) {
	key := name + "\x00" + strings.Join(args, "\x00")
	nssMu.Lock()
	c, hit := nssCache[key]
	nssMu.Unlock()
	if hit && time.Since(c.t) < cacheTTL {
		return c.out, c.ok
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, name, args...).Output()
	c = cached{strings.TrimSpace(string(b)), err == nil, time.Now()}
	nssMu.Lock()
	if len(nssCache) > 4096 {
		nssCache = map[string]cached{}
	}
	nssCache[key] = c
	nssMu.Unlock()
	return c.out, c.ok
}

// account: passwd or group entry by name or number; returns name and id
func account(db, key string) (string, int, bool) {
	out, ok := nss("getent", db, key)
	if !ok {
		return "", 0, false
	}
	f := strings.Split(strings.SplitN(out, "\n", 2)[0], ":")
	if len(f) < 3 {
		return "", 0, false
	}
	id, err := strconv.Atoi(f[2])
	return f[0], id, err == nil
}

// unixUser: the Linux account for a name sent by a client (Windows sends any case)
func unixUser(name string) (string, int, bool) {
	if !validName.MatchString(name) {
		return "", 0, false
	}
	for _, n := range []string{name, strings.ToLower(name)} {
		if real, id, ok := account("passwd", n); ok && strings.EqualFold(real, name) {
			return real, id, true
		}
	}
	return "", 0, false
}

// groupIDs: all groups of a user, primary group first
func groupIDs(user string) []int {
	out, ok := nss("id", "-G", "--", user)
	if !ok {
		return nil
	}
	var l []int
	for _, f := range strings.Fields(out) {
		if n, err := strconv.Atoi(f); err == nil {
			l = append(l, n)
		}
	}
	return l
}

// guest: the fixed SMB account of cs-team (password "guest"), always active. It reaches only shares of
// mode guest; in Linux it is nobody.
const guestName = "guest"

// accounts: where users and groups come from - Linux (standalone) or cs-team
type accounts interface {
	NTHash(name string) (string, bool)
	Token(name string) (real string, uid int, gids []int, ok bool)
	LookupName(ctx context.Context, name string) (id int, isGroup bool, ok bool)
	LookupID(ctx context.Context, id int, group bool) (string, bool)
	List() (users, groups map[string]int)
	IsAdmin(name string) bool
}

// withGuest adds the account guest to a source of accounts
type withGuest struct{ accounts }

func (w withGuest) NTHash(name string) (string, bool) {
	if strings.EqualFold(name, guestName) {
		return osacct.NTHash(guestName), true
	}
	return w.accounts.NTHash(name)
}

func (w withGuest) Token(name string) (string, int, []int, bool) {
	if strings.EqualFold(name, guestName) {
		return guestName, nobodyID, []int{nobodyID}, true
	}
	return w.accounts.Token(name)
}

func (w withGuest) IsAdmin(name string) bool {
	return !strings.EqualFold(name, guestName) && w.accounts.IsAdmin(name)
}

// linuxAccounts: users and groups of Linux, NT hashes from <confdir>/passwd
type linuxAccounts struct {
	dir    string
	admins func() []string
}

func (l linuxAccounts) NTHash(name string) (string, bool) {
	n, _, ok := unixUser(name)
	if !ok {
		return "", false
	}
	m, err := readPasswd(l.dir)
	if err != nil || m[n] == "" {
		return "", false
	}
	return m[n], true
}

func (l linuxAccounts) Token(name string) (string, int, []int, bool) {
	n, uid, ok := unixUser(name)
	if !ok {
		return "", 0, nil, false
	}
	return n, uid, groupIDs(n), true
}

func (l linuxAccounts) LookupName(ctx context.Context, name string) (int, bool, bool) {
	return lookupName(ctx, name)
}

func (l linuxAccounts) LookupID(ctx context.Context, id int, group bool) (string, bool) {
	return lookupID(ctx, id, group)
}

func (l linuxAccounts) List() (map[string]int, map[string]int) {
	return listIDs("passwd"), listIDs("group")
}

func (l linuxAccounts) IsAdmin(name string) bool { return isAdmin(l.admins(), name) }
func lookupName(ctx context.Context, name string) (int, bool, bool) {
	if _, uid, ok := unixUser(name); ok {
		return uid, false, true
	}
	if validName.MatchString(name) {
		for _, n := range []string{name, strings.ToLower(name)} {
			if real, gid, ok := account("group", n); ok && strings.EqualFold(real, name) {
				return gid, true, true
			}
		}
	}
	return 0, false, false
}

func lookupID(_ context.Context, id int, group bool) (string, bool) {
	db := "passwd"
	if group {
		db = "group"
	}
	n, got, ok := account(db, strconv.Itoa(id))
	return n, ok && got == id
}

// listIDs: accounts with id >= 1000 (with sssd only if enumeration is enabled)
func listIDs(db string) map[string]int {
	m := map[string]int{}
	out, _ := nss("getent", db)
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 {
			continue
		}
		if id, err := strconv.Atoi(f[2]); err == nil && id >= minID && id != nobodyID {
			m[f[0]] = id
		}
	}
	return m
}

// isAdmin: listed by name or as member of a listed @group
func isAdmin(admins []string, user string) bool {
	n, _, ok := unixUser(user)
	if !ok {
		return false
	}
	gids := groupIDs(n)
	for _, a := range admins {
		if g, isGrp := strings.CutPrefix(a, "@"); isGrp {
			if _, gid, ok := account("group", g); ok {
				for _, x := range gids {
					if x == gid {
						return true
					}
				}
			}
		} else if a == n {
			return true
		}
	}
	return false
}

func passwdPath(dir string) string { return filepath.Join(dir, "passwd") }

// readPasswd: lines name:NTHASH
func readPasswd(dir string) (map[string]string, error) {
	m := map[string]string{}
	f, err := os.Open(passwdPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return m, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if n, h, ok := strings.Cut(strings.TrimSpace(s.Text()), ":"); ok && !strings.HasPrefix(n, "#") {
			m[n] = h
		}
	}
	return m, s.Err()
}
