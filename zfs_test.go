package main

import "testing"

func TestZFSShares(t *testing.T) {
	got := addZFS([]Share{{Name: "data", Mode: "files", Path: "/srv/data"}, {Name: "old", Mode: "files", Path: "/tank/a"}}, []zfsFS{
		{Name: "tank/a", Mount: "/tank/a", ShareSMB: "on"},
		{Name: "tank/a/child", Mount: "/tank/a/child", ShareSMB: "on"}, // inherited: overlaps the parent
		{Name: "tank/g", Mount: "/tank/g", ShareSMB: "name=pub,guestok=true"},
		{Name: "tank/h", Mount: "/tank/h", ShareSMB: "on", CsMode: "guest"},
		{Name: "tank/off", Mount: "/tank/off", ShareSMB: "off", CsMode: "guest"},
		{Name: "tank/r", Mount: "/tank/r", ShareSMB: "on", CsMode: "read"},
	}, false)
	want := map[string]string{"data": "files", "tank_a": "files", "pub": "guest", "tank_h": "guest", "tank_r": "read"}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for _, s := range got {
		if want[s.Name] != s.Mode {
			t.Fatalf("%+v", s)
		}
	}
}

// simple mode: sharesmb alone, everything is guest, ro = read, cs:smbmode=off still switches off
func TestZFSGuestOnly(t *testing.T) {
	got := addZFS(nil, []zfsFS{
		{Name: "tank/a", Mount: "/tank/a", ShareSMB: "on"},
		{Name: "tank/a/child", Mount: "/tank/a/child", ShareSMB: "on"},
		{Name: "tank/ro", Mount: "/tank/ro", ShareSMB: "name=pub,ro"},
		{Name: "tank/f", Mount: "/tank/f", ShareSMB: "on", CsMode: "files"},
		{Name: "tank/off", Mount: "/tank/off", ShareSMB: "on", CsMode: "off"},
		{Name: "tank/none", Mount: "/tank/none", ShareSMB: "off"},
	}, true)
	want := map[string]string{"tank_a": "guest", "tank_a_child": "guest", "pub": "read", "tank_f": "guest"}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for _, s := range got {
		if want[s.Name] != s.Mode {
			t.Fatalf("%+v", s)
		}
	}
}
