package main

// csteam.go: users and groups of a cs-team data folder (read only). The membership functions below are
// copied unchanged from cs-team 0.85.0 (package auth), so users get the same SIDs as with cs-team.

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultGroup = "alluser"
	AdminGroup   = "globaladmins"
	GAdminGroup  = "groupadmins"
	DefaultUnit  = "all"
)

type Account struct {
	NTHash    string   `json:"ntHash"`
	Disabled  bool     `json:"disabled"`
	Admin     bool     `json:"admin"`
	SMBGuest  bool     `json:"smbGuest"`
	Guest     bool     `json:"guest"`
	Expires   string   `json:"expires"`
	Source    string   `json:"source"`
	Uid       int      `json:"uid"`
	Groups    []string `json:"groups"`
	DirGroups []string `json:"dirGroups"`
	Member    []string `json:"-"`
}

type Group struct {
	Gid    int      `json:"gid"`
	Admins []string `json:"admins"`
	Dir    []string `json:"dir"`
	Sub    []string `json:"sub"`
	Unit   []string `json:"unit"`
	Units  []string `json:"units"`
}

// csteamAccounts reads users.json and groups.json, at most every 2 seconds.
type csteamAccounts struct {
	dir  string
	mu   sync.Mutex
	load time.Time
	us   map[string]Account
	gs   map[string]Group
}

func (c *csteamAccounts) data() (map[string]Account, map[string]Group) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.load) < 2*time.Second {
		return c.us, c.gs
	}
	read := func(name string, v any) error {
		b, err := os.ReadFile(filepath.Join(c.dir, ".csteam", "users", name))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		return json.Unmarshal(b, v)
	}
	us, gs := map[string]Account{}, map[string]Group{}
	if err := errors.Join(read("users.json", &us), read("groups.json", &gs)); err != nil {
		log.Printf("cs-team accounts: %v", err) // keep the last good state
		return c.us, c.gs
	}
	us = resolveMembers(us, gs)
	expireGuests(us)
	c.us, c.gs, c.load = us, gs, time.Now()
	return us, gs
}

func (c *csteamAccounts) user(name string) (string, Account, bool) {
	name = strings.ToLower(name)
	us, _ := c.data()
	a, ok := us[name]
	return name, a, ok && !a.Disabled
}

func (c *csteamAccounts) NTHash(name string) (string, bool) {
	_, a, ok := c.user(name)
	return a.NTHash, ok && a.NTHash != ""
}

func (c *csteamAccounts) Token(name string) (string, int, []int, bool) {
	n, a, ok := c.user(name)
	if !ok || a.Uid <= 0 {
		return "", 0, nil, false
	}
	_, gs := c.data()
	var gids []int
	for _, g := range effGroups(a) {
		if x, ok := gs[g]; ok {
			gids = append(gids, x.Gid)
		}
	}
	return n, a.Uid, gids, true
}

func (c *csteamAccounts) LookupName(_ context.Context, name string) (int, bool, bool) {
	if _, a, ok := c.user(name); ok {
		return a.Uid, false, true
	}
	_, gs := c.data()
	for n, g := range gs {
		if strings.EqualFold(n, name) {
			return g.Gid, true, true
		}
	}
	return 0, false, false
}

func (c *csteamAccounts) LookupID(_ context.Context, id int, group bool) (string, bool) {
	us, gs := c.data()
	if group {
		for n, g := range gs {
			if g.Gid == id {
				return n, true
			}
		}
		return "", false
	}
	for n, a := range us {
		if a.Uid == id && !a.Disabled {
			return n, true
		}
	}
	return "", false
}

func (c *csteamAccounts) List() (users, groups map[string]int) {
	us, gs := c.data()
	users, groups = map[string]int{}, map[string]int{}
	for n, a := range us {
		if !a.Disabled {
			users[n] = a.Uid
		}
	}
	for n, g := range gs {
		groups[n] = g.Gid
	}
	return
}

func (c *csteamAccounts) IsAdmin(name string) bool {
	_, a, ok := c.user(name)
	return ok && a.Admin
}

// ---- copied from cs-team ----
// resolveMembers: Mitgliedschaften aus den Gruppenlisten berechnen (KISS-Regel 0.55 - "Zugehoerigkeit darf aus dem
// Verzeichnis kommen, Verantwortung nie"). Zwei Quellen:
//
//	Group.Dir ("DOMAENE\gruppe", "lehrer"): wer in dieser Verzeichnisgruppe ist (Account.DirGroups, beim Login
//	  gelesen), wird Mitglied der Gruppe.
//	tGroup.Sub ("@klasse5a", "klasse5a"):  wer in der cs-team-Untergruppe ist, wird Mitglied der Gruppe
//	  (auch mehrstufig; Schleifen enden nach höchstens len(gs) Runden).
//	Group.Unit ("#schule"):                wer in einer Gruppe dieser Organisation ist, wird Mitglied der Gruppe.
//
// Das Ergebnis steht in Account.Member (nur im Speicher, wird nie geschrieben); die Handliste bleibt unberührt.
func resolveMembers(us map[string]Account, gs map[string]Group) map[string]Account {
	if len(us) == 0 || len(gs) == 0 {
		return us
	}
	mem := make(map[string]map[string]bool, len(us))
	for n, u := range us {
		s := make(map[string]bool, len(u.Groups)+len(u.DirGroups))
		for _, g := range u.Groups {
			s[g] = true
		}
		mem[n] = s
	}
	_, hasAG := gs[AdminGroup]
	_, hasGA := gs[GAdminGroup]
	for n, u := range us { // Systemgruppen (sysgroups.go): globaladmins = Admin-Recht, groupadmins = Eintrag in einer Admin-Liste
		if hasAG && u.Admin {
			mem[n][AdminGroup] = true
		}
	}
	if hasGA {
		for _, g := range gs {
			for _, an := range g.Admins {
				if s, ok := mem[an]; ok {
					s[GAdminGroup] = true
				}
			}
		}
	}
	for n, u := range us { // Verzeichnisgruppen
		if u.Source != "dir" || len(u.DirGroups) == 0 {
			continue
		}
		for gn, g := range gs {
			if len(g.Dir) == 0 || mem[n][gn] {
				continue
			}
			for _, e := range g.Dir {
				if dirMatch(e, u.DirGroups) {
					mem[n][gn] = true
					break
				}
			}
		}
	}
	for round := 0; round <= len(gs)+1; round++ { // Untergruppen und Organisationen bis zum Stillstand
		changed := false
		for gn, g := range gs {
			pull := func(s string) { // wer in der Quelle s ist, wird Mitglied von gn
				if s == "" || s == gn {
					return
				}
				for n := range us {
					if mem[n][s] && !mem[n][gn] {
						mem[n][gn] = true
						changed = true
					}
				}
			}
			for _, e := range g.Sub {
				pull(subRef(e))
			}
			for _, e := range g.Unit { // "#schule": alle Mitglieder der Gruppen dieser Organisation
				for _, s := range unitGroups(gs, orgRef(e)) {
					pull(s)
				}
			}
		}
		if !changed {
			break
		}
	}
	out := make(map[string]Account, len(us))
	for n, u := range us {
		u.Member = nil
		for g := range mem[n] {
			if g != "" && !contains(u.Groups, g) {
				u.Member = append(u.Member, g)
			}
		}
		sort.Strings(u.Member)
		out[n] = u
	}
	return out
}

// expireGuests (nach resolveMembers): abgelaufene Gaeste gelten als gesperrt; Gaeste haben nie abgeleitete Mitgliedschaften.
func expireGuests(m map[string]Account) {
	now := today()
	for n, u := range m {
		if u.SMBGuest {
			u.Member = nil // SMB-Gast: nie Mitglied (keine abgeleiteten Gruppen)
			m[n] = u
			continue
		}
		if !u.Guest {
			continue
		}
		u.Member = nil
		if u.Expires == "" || u.Expires < now {
			u.Disabled = true
		}
		m[n] = u
	}
}

func today() string { return time.Now().Format("2006-01-02") }

// subRef: Verweis auf eine cs-team-Untergruppe ("@klasse5a" oder "klasse5a"); leer = ungültig.
func subRef(e string) string {
	e = strings.ToLower(strings.TrimSpace(e))
	if e == "" || e == "@" {
		return ""
	}
	return strings.TrimPrefix(e, "@")
}

// orgRef: Verweis auf eine Organisation ("#schule", auch "schule#" ist keiner); leer = kein Organisations-Eintrag.
func orgRef(e string) string {
	e = strings.ToLower(strings.TrimSpace(e))
	if !strings.HasPrefix(e, "#") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(e, "#"))
}

// unitGroups: Gruppen, die der Organisation zugeordnet sind. Die Standard-Organisation "all" erbt bewusst nicht:
// sie steht für "keine andere Zuordnung" und wäre sonst gleichbedeutend mit "alle Gruppenmitglieder".
func unitGroups(gs map[string]Group, unit string) []string {
	if unit == "" || unit == DefaultUnit {
		return nil
	}
	var out []string
	for n, g := range gs {
		if contains(g.Units, unit) {
			out = append(out, n)
		}
	}
	return out
}

// dirMatch: passt der Eintrag "want" auf eine der Verzeichnisgruppen "have"? Der Domänenteil ist beim Vergleich nicht
// maßgeblich (in der Regel ist nur ein Verzeichnis eingerichtet): "lehrer" und "schule.de\lehrer" bedeuten dasselbe.
func dirMatch(want string, have []string) bool {
	w := dirKey(want)
	if w == "" {
		return false
	}
	for _, h := range have {
		if h = dirKey(h); h == w || dirName(h) == dirName(w) {
			return true
		}
	}
	return false
}

// dirKey: Vergleichsform eines Verzeichnisgruppennamens: Kleinschreibung, LDAP-DN auf den Kurznamen reduziert
// ("CN=Lehrer,OU=Schule" -> "lehrer"); "DOMAENE\gruppe" bleibt vollständig.
func dirKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.Contains(s, "=") {
		s = strings.ToLower(cn(s))
	}
	return s
}

// dirName: Name ohne Domäne: "schule.de\lehrer" -> "lehrer".
func dirName(s string) string {
	if i := strings.LastIndexByte(s, '\\'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// cn: "CN=lehrer,OU=Schule" -> "lehrer"; ohne "=" unverändert.
func cn(s string) string {
	if i := strings.Index(s, "="); i >= 0 {
		if c, _, ok := strings.Cut(s, ","); ok {
			s = c
		}
		s = s[i+1:]
	}
	return strings.TrimSpace(s)
}

func contains(l []string, x string) bool {
	for _, y := range l {
		if y == x {
			return true
		}
	}
	return false
}

// handGroups: Handliste eines Kontos (Account.Groups); leer = Standardgruppe. Anders als effGroups enthält sie keine
// aus dem Verzeichnis oder über Untergruppen abgeleiteten Mitgliedschaften (KISS-Regel 0.55).
func handGroups(u Account) []string {
	if u.SMBGuest {
		return nil // SMB-Gast: in keiner Gruppe, auch nicht der Standardgruppe
	}
	if len(u.Groups) == 0 {
		return []string{DefaultGroup}
	}
	return u.Groups
}

// effGroups: alle Gruppen eines Kontos: Handliste (Account.Groups) + berechnete Mitgliedschaften (Account.Member,
// aus Group.Dir/Group.Sub). Das ist der EINZIGE Rechenweg für Mitgliedschaft: Bereiche, Freigaben, Ordner, Chat und
// Aufgaben fragen immer hier - wer nicht in effGroups steht, ist nicht Mitglied.
func effGroups(u Account) []string {
	if len(u.Member) == 0 {
		return handGroups(u)
	}
	out := make([]string, 0, len(u.Groups)+len(u.Member))
	seen := map[string]bool{}
	for _, x := range append(append([]string{}, u.Groups...), u.Member...) {
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

