//go:build !darwin && !linux

package operator

import "errors"

func peerCreds(int) (Creds, error) {
	return Creds{}, errors.New("peer credentials are not supported on this platform")
}
