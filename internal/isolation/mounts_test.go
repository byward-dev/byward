package isolation

import (
	"slices"
	"strings"
	"testing"
)

// The container's root, an overlay, as every table below starts.
const overlayRoot = "139 89 0:63 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w"

func parsed(t *testing.T, lines ...string) Mounts {
	t.Helper()
	m, err := ParseMounts(strings.Join(lines, "\n") + "\n")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAPathsSecondNamesAreWhereOtherMountsShowIt(t *testing.T) {
	for _, c := range []struct {
		name, path string
		mounts     []string
		want       []SecondName
	}{
		{"one mount", "/keys", []string{"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw"}, nil},
		{"mounted twice", "/keys", []string{
			"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
			"141 139 254:1 /vol/keys /data/keys rw - ext4 /dev/vda1 rw",
		}, []SecondName{{Path: "/data/keys", Mount: "/data/keys"}}},
		{"a file in a directory mounted twice, not created yet", "/state/db", []string{
			"140 139 254:1 /vol/state /state rw - ext4 /dev/vda1 rw",
			"141 139 254:1 /vol/state /data/state rw - ext4 /dev/vda1 rw",
		}, []SecondName{{Path: "/data/state/db", Mount: "/data/state"}}},
		{"a mount of a directory above", "/keys", []string{
			"140 139 254:1 /vol /data rw shared:7 master:1 - ext4 /dev/vda1 rw",
			"141 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
		}, []SecondName{{Path: "/data/keys", Mount: "/data"}}},
		{"a part of it mounted", "/keys", []string{
			"140 139 0:80 / /keys ro - tmpfs tmpfs rw",
			"141 139 0:80 /..2027_01_01 /opt ro - tmpfs tmpfs rw",
		}, []SecondName{{Path: "/opt", Mount: "/opt", Part: true}}},
		{"a bind mount of the root's own directory", "/var/keys", []string{"140 139 0:63 /var/keys /data/keys rw - overlay overlay rw"},
			[]SecondName{{Path: "/data/keys", Mount: "/data/keys"}}},
		{"two subpaths of one volume", "/keys", []string{
			"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
			"141 139 254:1 /vol/keys-old /data rw - ext4 /dev/vda1 rw",
		}, nil},
		{"one path on two file systems", "/keys", []string{
			"140 139 254:1 /keys /keys rw - ext4 /dev/vda1 rw",
			"141 139 254:2 /keys /data rw - ext4 /dev/vdb1 rw",
		}, nil},
		{"a second mount hidden by one on it", "/keys", []string{
			"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
			"141 139 254:1 /vol/keys /data/keys rw - ext4 /dev/vda1 rw",
			"142 141 0:81 / /data/keys rw - tmpfs tmpfs rw",
		}, nil},
		{"a second mount hidden by one above it", "/keys", []string{
			"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
			"141 139 254:1 /vol/keys /data/keys rw - ext4 /dev/vda1 rw",
			"142 139 0:81 / /data rw - tmpfs tmpfs rw",
		}, nil},
		{"the directory above has another mount where the keys would be", "/keys", []string{
			"140 139 254:1 /vol /data rw - ext4 /dev/vda1 rw",
			"141 140 0:81 / /data/keys rw - tmpfs tmpfs rw",
			"142 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
		}, nil},
		{"escaped characters", "/my keys", []string{
			`140 139 254:1 /a\040b\134c /my\040keys rw - ext4 /dev/vda1 rw`,
			`141 139 254:1 /a\040b\134c /data/tab\011nl\012 rw - ext4 /dev/vda1 rw`,
		}, []SecondName{{Path: "/data/tab\tnl\n", Mount: "/data/tab\tnl\n"}}},
		{"a namespace file's mount, whose root is no path", "/keys", []string{
			"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
			"141 139 0:4 net:[4026532281] /run/netns/a rw - nsfs nsfs rw",
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := parsed(t, append([]string{overlayRoot}, c.mounts...)...).SecondNames(c.path); !slices.Equal(got, c.want) {
				t.Errorf("second names of %s: %+v, want %+v", c.path, got, c.want)
			}
		})
	}
}

// The first root file system is its own parent, and the one the system runs from is mounted on it.
func TestTheRootMountedLastIsTheOneInUse(t *testing.T) {
	m := parsed(t, "1 1 0:2 / / rw - rootfs rootfs rw", "20 1 254:1 / / rw - ext4 /dev/vda1 rw", "21 20 254:1 /srv/keys /keys rw - ext4 /dev/vda1 rw")
	want := []SecondName{{Path: "/srv/keys", Mount: "/"}}
	if got := m.SecondNames("/keys"); !slices.Equal(got, want) {
		t.Errorf("second names: %+v, want %+v", got, want)
	}
}

func TestAMountTableThatIsNotUnderstoodIsAnError(t *testing.T) {
	for name, text := range map[string]string{
		"empty":                     "",
		"too few fields":            overlayRoot + "\n140 139 254:1 /keys\n",
		"an ID that is no number":   overlayRoot + "\nx 139 254:1 / /keys rw - ext4 a rw\n",
		"a parent that is none":     overlayRoot + "\n140 x 254:1 / /keys rw - ext4 a rw\n",
		"no device number":          overlayRoot + "\n140 139 ext4 / /keys rw - ext4 a rw\n",
		"a relative mount point":    overlayRoot + "\n140 139 254:1 / keys rw - ext4 a rw\n",
		"no mount at /, a chroot's": "140 139 254:1 / /keys rw - ext4 a rw\n",
	} {
		if _, err := ParseMounts(text); err == nil {
			t.Errorf("%s: parsed, want an error", name)
		}
	}
}
