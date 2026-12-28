//go:build linux

package stdio

// metadataCalls are the calls the launcher's filter must refuse on arm64, by their kernel numbers
// (include/uapi/asm-generic/unistd.h): its table has only the *at and descriptor forms.
var metadataCalls = map[string]uint32{
	"setxattr": 5, "lsetxattr": 6, "fsetxattr": 7, "removexattr": 14, "lremovexattr": 15, "fremovexattr": 16,
	"fchmod": 52, "fchmodat": 53, "fchownat": 54, "fchown": 55, "utimensat": 88,
	"io_uring_setup": 425, "fchmodat2": 452, "setxattrat": 463, "removexattrat": 466, "file_setattr": 469,
}
