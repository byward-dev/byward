package isolation

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/byward-dev/byward/internal/fspath"
)

// Mounts is the process's mount table. With it, a path's other names are found: the places where
// a second mount shows the same file or directory (#1381).
type Mounts struct {
	all  []mount
	root mount // the one the process's / is on
}

// mount is one line of mountinfo (proc_pid_mountinfo(5)): the directory or file root of the file
// system dev, shown at point.
type mount struct {
	id, parent       uint64
	dev, root, point string
}

// SecondName is another path of a file or directory.
type SecondName struct {
	Path  string
	Mount string // where the mount that shows it is
	Part  string // what inside the directory it is a mount of, "" for all of it
}

// ParseMounts parses the text of a mountinfo file, for a process whose / is on the mount rootID.
func ParseMounts(text string, rootID uint64) (Mounts, error) {
	var m Mounts
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		c, ok := parseMount(line)
		if !ok {
			return Mounts{}, fmt.Errorf("line %d of the mount table is not understood", i+1)
		}
		m.all = append(m.all, c)
		if c.id == rootID {
			m.root = c
		}
	}
	if m.root.point != "/" {
		return Mounts{}, errors.New("the mount table does not show the mount / is on, as in a chroot")
	}
	return m, nil
}

// parseMount is one line of mountinfo: ID, parent's ID, device, root, mount point, options, any
// optional fields, a -, file system type and source.
func parseMount(line string) (mount, bool) {
	f := strings.Split(line, " ")
	sep := slices.Index(f, "-")
	if sep < 6 || len(f) < sep+3 {
		return mount{}, false
	}
	id, idErr := strconv.ParseUint(f[0], 10, 64)
	parent, parentErr := strconv.ParseUint(f[1], 10, 64)
	c := mount{id: id, parent: parent, dev: f[2], root: unescape(f[3]), point: unescape(f[4])}
	if fsType := f[sep+1]; fsType == "nfs" || fsType == "nfs4" {
		// NFS gives every mount the root /, and the directory in its source, host:/dir.
		if _, dir, ok := strings.Cut(unescape(f[sep+2]), ":/"); ok {
			c.root = "/" + dir
		}
	}
	return c, idErr == nil && parentErr == nil && strings.Contains(c.dev, ":") && filepath.IsAbs(c.point)
}

// unescape is a mountinfo field with its octal escapes (\040 for a space) decoded.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if c, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(c))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// at is the mount that shows the resolved path p. It goes down from the root as the kernel does: of
// the mounts on one mount, the one nearest its root is met first, and hides any below it. One over the
// root itself is never entered: a path starts below it.
func (m Mounts) at(p string) mount {
	cur := m.root
	for range m.all { // each step goes to another mount, so no table takes more
		var next *mount
		for i, c := range m.all {
			if c.parent == cur.id && c.id != cur.id && c.point != "/" && fspath.Within(c.point, p) && (next == nil || len(c.point) < len(next.point)) {
				next = &m.all[i]
			}
		}
		if next == nil {
			break
		}
		cur = *next
	}
	return cur
}

// SecondNames are the other paths at which the resolved path p, or a part of it, can be reached. What is
// mounted inside p is a part of it. p need not exist. Only the same file system is recognised: not a directory
// of an overlay's layers, nor a network share mounted twice as two file systems. A hard link is not found
// either: no table lists it.
func (m Mounts) SecondNames(p string) []SecondName {
	out := m.shownAt(p, true)
	for _, c := range m.all {
		if c.point == p || !fspath.Within(p, c.point) || m.at(c.point).id != c.id {
			continue
		}
		for _, n := range m.shownAt(c.point, true) {
			if fspath.Within(p, n.Path) {
				continue
			}
			if n.Part == "" {
				n.Part = c.point
			}
			out = append(out, n)
		}
	}
	return out
}

// WholeSecondNames are the SecondNames of p that show all of it, without the search for its parts, whose time
// grows with the square of the number of mounts inside p: all of them for the root.
func (m Mounts) WholeSecondNames(p string) []SecondName { return m.shownAt(p, false) }

// shownAt are the other paths at which mounts show p, or with parts a part of it, from the file system p is on.
func (m Mounts) shownAt(p string, parts bool) []SecondName {
	own := m.at(p)
	inFS := filepath.Join(own.root, below(own.point, p))
	var out []SecondName
	for _, c := range m.all {
		if c.dev != own.dev {
			continue
		}
		n := SecondName{Path: c.point, Mount: c.point}
		switch {
		case fspath.Within(c.root, inFS):
			n.Path = filepath.Join(c.point, below(c.root, inFS))
		case parts && fspath.Within(inFS, c.root):
			n.Part = filepath.Join(p, below(inFS, c.root))
		default:
			continue
		}
		if n.Path != p && m.at(n.Path).id == c.id { // not hidden by another mount
			out = append(out, n)
		}
	}
	return out
}

// IsMountPoint reports whether the resolved path p is where a mount is: no process that has the
// mount in its namespace can rename or remove it.
func (m Mounts) IsMountPoint(p string) bool { return m.at(p).point == p }

// below is p relative to dir, which holds it.
func below(dir, p string) string {
	rel, _ := filepath.Rel(dir, p)
	return rel
}
