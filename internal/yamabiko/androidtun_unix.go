// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package yamabiko

import "golang.org/x/sys/unix"

// dupFd duplicates the caller's descriptor (close-on-exec), so the run
// owns the copy it reads, writes and closes, and the original — Java's
// ParcelFileDescriptor — is never closed under its owner. Android builds
// carry the linux tag, so this is the Android path too.
//
// The duplicate is made non-blocking, which os.NewFile requires before
// it will put a descriptor in the runtime poller and honour read
// deadlines on it; without that, a read with nothing to read blocks
// past the run's end and stopping hangs. O_NONBLOCK is a property of
// the open file description the duplicate shares with the original, so
// the original becomes non-blocking too: the application does not read
// or write the descriptor while the core has it, and closes it after.
func dupFd(fd int) (int, error) {
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err := unix.SetNonblock(dup, true); err != nil {
		unix.Close(dup)
		return -1, err
	}
	return dup, nil
}
