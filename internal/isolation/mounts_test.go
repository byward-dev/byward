package isolation

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The container's root, an overlay.
const overlayRoot = "139 89 0:63 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w"

// parsed is the table of lines, whose first is the mount / is on.
func parsed(t *testing.T, lines ...string) Mounts {
	t.Helper()
	root, _, _ := strings.Cut(lines[0], " ")
	id, err := strconv.ParseUint(root, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseMounts(strings.Join(lines, "\n")+"\n", id)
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
		}, []SecondName{{Path: "/opt", Mount: "/opt", Part: "/keys/..2027_01_01"}}},
		{"another file system inside it, mounted again", "/keys", []string{
			"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
			"141 140 0:80 / /keys/part rw - tmpfs tmpfs rw",
			"142 139 0:80 / /data rw - tmpfs tmpfs rw",
		}, []SecondName{{Path: "/data", Mount: "/data", Part: "/keys/part"}}},
		{"a part of another file system inside it", "/keys", []string{
			"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
			"141 140 0:80 / /keys/part rw - tmpfs tmpfs rw",
			"142 139 0:80 /a/b /data rw - tmpfs tmpfs rw",
		}, []SecondName{{Path: "/data", Mount: "/data", Part: "/keys/part/a/b"}}},
		{"another file system inside it, mounted again inside it", "/keys", []string{
			"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
			"141 140 0:80 / /keys/a rw - tmpfs tmpfs rw",
			"142 140 0:80 / /keys/b rw - tmpfs tmpfs rw",
		}, nil},
		{"another file system inside it, hidden, and mounted again", "/keys", []string{
			"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
			"141 140 0:80 / /keys/part rw - tmpfs tmpfs rw",
			"142 141 0:81 / /keys/part rw - tmpfs tmpfs rw",
			"143 139 0:80 / /data rw - tmpfs tmpfs rw",
		}, nil},
		{"another file system beside it, mounted again", "/keys", []string{
			"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
			"141 139 0:80 / /models rw - tmpfs tmpfs rw",
			"142 139 0:80 / /data rw - tmpfs tmpfs rw",
		}, nil},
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
		{"a second mount hidden by another directory of its volume", "/keys", []string{
			"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
			"141 139 254:1 /vol/keys /data rw - ext4 /dev/vda1 rw",
			"142 141 254:1 /vol/other /data rw - ext4 /dev/vda1 rw",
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
		{"an escaped root", "/my keys", []string{`140 139 0:63 /my\040keys /data/keys rw - overlay overlay rw`},
			[]SecondName{{Path: "/data/keys", Mount: "/data/keys"}}},
		{"a mount over the root, which no path enters", "/keys", []string{
			"140 139 254:1 /vol/keys /keys rw - ext4 /dev/vda1 rw",
			"141 139 254:1 /vol/keys /data/keys rw - ext4 /dev/vda1 rw",
			"142 139 0:63 / / rw - overlay overlay rw",
		}, []SecondName{{Path: "/data/keys", Mount: "/data/keys"}}},
		{"two directories of one NFS server, whose roots are both /", "/keys", []string{
			"140 139 0:69 / /keys rw - nfs4 [fd00::1]:/exp/keys rw",
			"141 139 0:69 / /data rw - nfs4 [fd00::1]:/exp/models rw",
		}, nil},
		{"an NFS mount of a directory above", "/keys", []string{
			"140 139 0:69 / /keys rw shared:3 - nfs srv:/exp/keys rw",
			"141 139 0:69 / /data rw - nfs srv:/exp rw",
		}, []SecondName{{Path: "/data/keys", Mount: "/data"}}},
		{"a whole NFS server", "/keys", []string{
			"140 139 0:69 / /keys rw - nfs4 srv:/keys rw",
			"141 139 0:69 / /data rw - nfs4 srv:/ rw",
		}, []SecondName{{Path: "/data/keys", Mount: "/data"}}},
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

// The root the system started from stays in the table, below the one in use.
func TestTheRootInUseMayBeMountedOnAnother(t *testing.T) {
	m := parsed(t, "20 1 254:1 / / rw - ext4 /dev/vda1 rw", "1 1 0:2 / / rw - rootfs rootfs rw", "21 20 254:1 /srv/keys /keys rw - ext4 /dev/vda1 rw")
	want := []SecondName{{Path: "/srv/keys", Mount: "/"}}
	if got := m.SecondNames("/keys"); !slices.Equal(got, want) {
		t.Errorf("second names: %+v, want %+v", got, want)
	}
}

func TestAMountTableThatIsNotUnderstoodIsAnError(t *testing.T) {
	for name, text := range map[string]string{
		"empty":                         "",
		"too few fields":                overlayRoot + "\n140 139 254:1 /keys\n",
		"an ID that is no number":       overlayRoot + "\nx 139 254:1 / /keys rw - ext4 a rw\n",
		"a parent ID that is no number": overlayRoot + "\n140 x 254:1 / /keys rw - ext4 a rw\n",
		"no device number":              overlayRoot + "\n140 139 ext4 / /keys rw - ext4 a rw\n",
		"a relative mount point":        overlayRoot + "\n140 139 254:1 / keys rw - ext4 a rw\n",
		"no source":                     overlayRoot + "\n140 139 254:1 / /keys rw - ext4\n",
		"no separator":                  overlayRoot + "\n140 139 254:1 / /keys rw shared:1 ext4 a rw\n",
		"the mount / is on left out, as in a chroot": "140 139 254:1 / /keys rw - ext4 a rw\n",
	} {
		if _, err := ParseMounts(text, 139); err == nil {
			t.Errorf("%s: parsed, want an error", name)
		}
	}
}
