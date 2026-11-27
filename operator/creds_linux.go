package operator

import (
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"
)

// peerCreds uses SO_PEERCRED, which only carries the primary group, so
// supplementary groups come from the user database.
func peerCreds(fd int) (Creds, error) {
	u, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return Creds{}, err
	}
	c := Creds{UID: u.Uid, GIDs: []uint32{u.Gid}}
	if account, err := user.LookupId(strconv.FormatUint(uint64(u.Uid), 10)); err == nil {
		if ids, err := account.GroupIds(); err == nil {
			for _, id := range ids {
				if n, err := strconv.ParseUint(id, 10, 32); err == nil {
					c.GIDs = append(c.GIDs, uint32(n))
				}
			}
		}
	}
	return c, nil
}
