package logging

// Failing tells a background loop which of its failures to log: the first after a success, so a
// failure that repeats at every tick is logged once until the loop succeeds again. The zero value
// has not failed.
type Failing struct{ failing bool }

// First records a failure and reports whether it is the first since the last success.
func (f *Failing) First() bool {
	first := !f.failing
	f.failing = true
	return first
}

// Recovered records a success.
func (f *Failing) Recovered() { f.failing = false }
