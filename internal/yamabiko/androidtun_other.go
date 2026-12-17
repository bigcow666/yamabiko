// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package yamabiko

import "errors"

// dupFd has no meaning off Linux/Android, where there is no VpnService
// descriptor to duplicate; RunAndroidTun fails here rather than pretend.
func dupFd(fd int) (int, error) {
	return -1, errors.New("android TUN mode runs on Android (and Linux) only")
}
