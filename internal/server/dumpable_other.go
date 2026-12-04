//go:build !linux

package server

// NonDumpable does nothing off Linux: byward's darwin builds are for development (#786).
func NonDumpable() error { return nil }
