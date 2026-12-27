//go:build !linux

package isolation

// ChildSubreaper does nothing: a child subreaper is Linux's, and byward's other builds are for
// development.
func ChildSubreaper() error { return nil }

// IsChildSubreaper is false off Linux.
func IsChildSubreaper() bool { return false }
