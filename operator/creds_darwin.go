package operator

import "golang.org/x/sys/unix"

// peerCreds reads the connecting process's own group list, so it reflects
// exactly the groups that process runs with.
func peerCreds(fd int) (Creds, error) {
	x, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return Creds{}, err
	}
	n := min(int(x.Ngroups), len(x.Groups))
	return Creds{UID: x.Uid, GIDs: append([]uint32(nil), x.Groups[:n]...)}, nil
}
