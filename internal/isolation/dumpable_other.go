//go:build !linux

package isolation

// NonDumpable does nothing off Linux: byward's darwin builds are for development (#786).
func NonDumpable() error { return nil }
