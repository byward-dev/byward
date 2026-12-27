//go:build darwin

package stdio

// watch does nothing until Close: macOS has no child subreaper, so byward has no orphans.
func (r *Reaper) watch() {
	defer close(r.done)
	<-r.stop
}

// children finds none: without /proc, the Reaper reaps and kills nothing.
func children() []int { return nil }
