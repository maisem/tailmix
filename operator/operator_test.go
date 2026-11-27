package operator

import (
	"os/user"
	"strconv"
	"testing"
)

func TestParseResolvesNames(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	group, err := user.LookupGroupId(me.Gid)
	if err != nil {
		t.Skip(err)
	}
	uid, _ := strconv.ParseUint(me.Uid, 10, 32)
	gid, _ := strconv.ParseUint(me.Gid, 10, 32)
	stranger := Creds{UID: uint32(uid) + 1, GIDs: []uint32{uint32(gid) + 1}}

	byName, err := Parse([]string{me.Username})
	if err != nil {
		t.Fatal(err)
	}
	if !byName.Allows(Creds{UID: uint32(uid)}) || byName.Allows(stranger) {
		t.Errorf("user name %q did not select exactly that user", me.Username)
	}
	byGroup, err := Parse([]string{"group:" + group.Name})
	if err != nil {
		t.Fatal(err)
	}
	member := Creds{UID: uint32(uid) + 1, GIDs: []uint32{7, uint32(gid)}}
	if !byGroup.Allows(member) || byGroup.Allows(stranger) {
		t.Errorf("group %q did not select exactly its members", group.Name)
	}
	if !new(Set).Allows(Creds{UID: 0}) {
		t.Error("root is not allowed")
	}
}

func TestParseRejectsUnknown(t *testing.T) {
	for _, spec := range []string{"tailmix-no-such-user", "group:tailmix-no-such-group", "uid:-1", "pid:1", "uid:"} {
		if _, err := Parse([]string{spec}); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", spec)
		}
	}
}
