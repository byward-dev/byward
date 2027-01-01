//go:build !linux

package isolation

import "errors"

// ReadMounts fails off Linux: the plan asks only where Landlock is.
func ReadMounts() (Mounts, error) { return Mounts{}, errors.ErrUnsupported }
