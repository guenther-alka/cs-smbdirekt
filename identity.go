package main

// identity.go: accounts. cs-smbdirekt has no user management and no passwords of its own (archived, the
// maintained version is cs-team). Standalone there is only the account guest. With CSTEAM_DIR the users
// and groups of a cs-team data folder are read (read only, see csteam.go).

import (
	"context"
	"strings"

	"cs-smbdirekt/smb"
)

const nobodyID = 65534

// guest: the fixed SMB account (password "guest"), always active. It reaches only shares of mode guest;
// in Linux it is nobody.
const guestName = "guest"

// accounts: where users and groups come from - nowhere (standalone) or a cs-team data folder
type accounts interface {
	NTHash(name string) (string, bool)
	Token(name string) (real string, uid int, gids []int, ok bool)
	LookupName(ctx context.Context, name string) (id int, isGroup bool, ok bool)
	LookupID(ctx context.Context, id int, group bool) (string, bool)
	List() (users, groups map[string]int)
	IsAdmin(name string) bool
}

// noAccounts: standalone, only guest exists (see withGuest)
type noAccounts struct{}

func (noAccounts) NTHash(string) (string, bool)                         { return "", false }
func (noAccounts) Token(string) (string, int, []int, bool)              { return "", 0, nil, false }
func (noAccounts) LookupName(context.Context, string) (int, bool, bool) { return 0, false, false }
func (noAccounts) LookupID(context.Context, int, bool) (string, bool)   { return "", false }
func (noAccounts) List() (map[string]int, map[string]int)               { return nil, nil }
func (noAccounts) IsAdmin(string) bool                                  { return false }

// withGuest adds the account guest to a source of accounts
type withGuest struct{ accounts }

func (w withGuest) NTHash(name string) (string, bool) {
	if strings.EqualFold(name, guestName) {
		return smb.NTHash(guestName), true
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
