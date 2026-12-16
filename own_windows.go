//go:build windows

package main

// own_windows.go: Windows has no Unix owners. Files are accessed with the rights of the account the server
// runs under; who may do what on a share is decided by its mode and ACL file, as on Linux.

import "cs-smbdirekt/store"

func rootOwner(store.Store) func(string) (string, string, bool) {
	return func(string) (string, string, bool) { return "", "", false }
}

func ownCreated(accounts, string, string, bool) {}
