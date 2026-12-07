//go:build !(linux || darwin || freebsd)

package main

// noEcho can't turn the terminal's echo off here: the password shows as it is typed.
var noEcho = leaveEcho
