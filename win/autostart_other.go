//go:build !windows

package main

func init() {
	autostartSupported = false
}
