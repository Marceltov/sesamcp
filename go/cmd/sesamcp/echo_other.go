//go:build !(linux || darwin || freebsd)

package main

import "os"

func noEcho(*os.File) func() { return func() {} }
