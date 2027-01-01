package isolation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/byward-dev/byward/internal/fspath"
)

// Mounts is the process's mount table. With it, a path's other names are found: the places where
// a second mount shows the same file or directory (#1381).
type Mounts struct {
	all  []mount
	root mount // the one at /
}

// mount is one line of mountinfo (proc_pid_mountinfo(5)): the directory or file root of the file
// system dev, shown at point.
type mount struct {
	id, parent       int
	dev, root, point string
}

// SecondName is another path of a file or directory.
type SecondName struct {
	Path  string
	Mount string // where the mount that shows it is
	Part  bool   // it is a mount of something inside the directory, not of all of it
}

// ReadMounts reads the running process's mount table.
func ReadMounts() (Mounts, error) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return Mounts{}, err
	}
	return ParseMounts(string(b))
}

// ParseMounts parses the text of a mountinfo file.
func ParseMounts(text string) (Mounts, error) {
	var m Mounts
	ids := map[int]bool{}
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		f := strings.Split(line, " ")
		if len(f) < 5 {
			return Mounts{}, fmt.Errorf("line %d of the mount table is not understood", i+1)
		}
		id, idErr := strconv.Atoi(f[0])
		parent, parentErr := strconv.Atoi(f[1])
		point := unescape(f[4])
		if idErr != nil || parentErr != nil || !strings.Contains(f[2], ":") || !filepath.IsAbs(point) {
			return Mounts{}, fmt.Errorf("line %d of the mount table is not understood", i+1)
		}
		ids[id] = true
		m.all = append(m.all, mount{id: id, parent: parent, dev: f[2], root: unescape(f[3]), point: point})
	}
	for _, c := range m.all {
		if c.point == "/" && (c.parent == c.id || !ids[c.parent]) {
			m.root = c
			return m, nil
		}
	}
	return Mounts{}, errors.New("the mount table has no mount at /, as in a chroot")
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
// the mounts on one mount, the one nearest its root is met first, and hides any below it.
func (m Mounts) at(p string) mount {
	cur := m.root
	for range m.all { // each step goes to another mount, so no table takes more
		var next *mount
		for i, c := range m.all {
			if c.parent == cur.id && c.id != cur.id && fspath.Within(c.point, p) && (next == nil || len(c.point) < len(next.point)) {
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

// SecondNames are the other paths at which the resolved path p, or a part of it, can be reached. p
// need not exist. Only the same file system is recognised: not a directory of an overlay's layers, nor a
// network share mounted twice as two file systems.
func (m Mounts) SecondNames(p string) []SecondName {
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
		case fspath.Within(inFS, c.root):
			n.Part = true
		default:
			continue
		}
		if n.Path != p && m.at(n.Path).id == c.id { // not hidden by another mount
			out = append(out, n)
		}
	}
	return out
}

// below is p relative to dir, which holds it.
func below(dir, p string) string {
	rel, _ := filepath.Rel(dir, p)
	return rel
}
