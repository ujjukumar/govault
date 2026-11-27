//go:build (!darwin || ios) && !windows

package main

func newHardwareKeychain() hardwareKeychain { return nil }
