// Package operator decides which local callers may manage tailmixd without
// being root.
package operator

import (
	"errors"
	"fmt"
	"net"
	"os/user"
	"strconv"
	"strings"
)

// Set is the users and groups allowed to manage tailmixd. Root is always
// allowed. The zero Set allows only root.
type Set struct {
	uids map[uint32]bool
	gids map[uint32]bool
}

// Parse resolves operator specs. A bare value is a user name; "uid:N",
// "gid:N" and "group:NAME" name a user ID, a group ID or a group. Names are
// resolved now, so an unknown name is an error rather than a silent no-op.
func Parse(specs []string) (*Set, error) {
	s := &Set{uids: map[uint32]bool{}, gids: map[uint32]bool{}}
	for _, spec := range specs {
		if err := s.add(spec); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// ParseValid is like Parse but skips specs that do not resolve, such as a
// user deleted since it was configured. It returns the indexes of the
// skipped specs.
func ParseValid(specs []string) (*Set, []int) {
	s := &Set{uids: map[uint32]bool{}, gids: map[uint32]bool{}}
	var skipped []int
	for i, spec := range specs {
		if err := s.add(spec); err != nil {
			skipped = append(skipped, i)
		}
	}
	return s, skipped
}

func (s *Set) add(spec string) error {
	kind, value, found := strings.Cut(spec, ":")
	if !found {
		kind, value = "user", spec
	}
	if value == "" {
		return fmt.Errorf("operator %q: empty value", spec)
	}
	var err error
	switch kind {
	case "user":
		var u *user.User
		if u, err = user.Lookup(value); err == nil {
			err = addID(s.uids, u.Uid)
		}
	case "uid":
		err = addID(s.uids, value)
	case "gid":
		err = addID(s.gids, value)
	case "group":
		var g *user.Group
		if g, err = user.LookupGroup(value); err == nil {
			err = addID(s.gids, g.Gid)
		}
	default:
		err = errors.New(`want NAME, uid:N, gid:N or group:NAME`)
	}
	if err != nil {
		return fmt.Errorf("operator %q: %w", spec, err)
	}
	return nil
}

func addID(m map[uint32]bool, id string) error {
	n, err := strconv.ParseUint(id, 10, 32)
	if err != nil {
		return fmt.Errorf("invalid ID %q", id)
	}
	m[uint32(n)] = true
	return nil
}

// Creds identifies the process on the other end of a Unix socket.
type Creds struct {
	UID uint32
	// GIDs holds the caller's primary and supplementary groups.
	GIDs []uint32
}

// Allows reports whether the caller may manage tailmixd.
func (s *Set) Allows(c Creds) bool {
	if c.UID == 0 {
		return true
	}
	if s == nil {
		return false
	}
	if s.uids[c.UID] {
		return true
	}
	for _, g := range c.GIDs {
		if s.gids[g] {
			return true
		}
	}
	return false
}

// PeerCreds returns the credentials of the process connected to conn, which
// must be a Unix socket.
func PeerCreds(conn net.Conn) (Creds, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return Creds{}, fmt.Errorf("peer credentials need a Unix socket, got %T", conn)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return Creds{}, err
	}
	var c Creds
	if cerr := raw.Control(func(fd uintptr) { c, err = peerCreds(int(fd)) }); cerr != nil {
		return Creds{}, cerr
	}
	return c, err
}
