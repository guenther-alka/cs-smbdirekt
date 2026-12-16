package smb

import "testing"

func TestNTHash(t *testing.T) {
	if h := NTHash("password"); h != "8846F7EAEE8FB117AD06BDD830B7586C" {
		t.Fatalf("NTHash(password) = %s", h)
	}
	if h := NTHash(""); h != "31D6CFE0D16AE931B73C59D7E0C089C0" {
		t.Fatalf("NTHash('') = %s", h)
	}
}
