package isolation

import "testing"

func TestTheRunningProcesssMountTableIsRead(t *testing.T) {
	m, err := ReadMounts()
	if err != nil {
		t.Fatal(err)
	}
	if got := m.at("/proc/self/status").point; got != "/proc" {
		t.Errorf("/proc/self/status is on the mount at %s, want /proc", got)
	}
}
