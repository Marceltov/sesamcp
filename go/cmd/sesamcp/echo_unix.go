//go:build linux || darwin || freebsd

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// noEcho turns the terminal's echo off while a password is typed, and gives back what turns it on again.
func noEcho(tty *os.File) func() {
	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, getTermios)
	if err != nil {
		return leaveEcho(tty) // no terminal
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ICANON | unix.ISIG
	if unix.IoctlSetTermios(fd, setTermios, &quiet) != nil {
		return leaveEcho(tty)
	}
	return func() { _ = unix.IoctlSetTermios(fd, setTermios, old) }
}
