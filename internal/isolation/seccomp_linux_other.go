//go:build linux && !amd64 && !arm64

package isolation

// filterArch, filterX32 and refusedCalls: byward has no syscall table for this arch, so the
// launcher refuses to run the command (restrictAndExec) rather than run it without the filter.
const (
	filterArch = 0
	filterX32  = false
)

var refusedCalls []uint32
