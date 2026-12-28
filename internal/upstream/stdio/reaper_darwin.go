//go:build darwin

package stdio

// watch does nothing until Close: macOS has no child subreaper, so byward has no orphans.
func (r *Reaper) watch() {
	defer close(r.done)
	<-r.stop
}

// children finds none: without /proc, the Reaper reaps and kills nothing.
func children() []child { return nil }

// killChild is never called: children finds none.
func killChild(process) bool { return false }
