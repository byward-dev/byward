// Package replica declares the state a part of byward keeps on one replica only (ADR-0036 §10):
// each part that keeps such state declares it, and says how byward stays right on several replicas
// regardless, or that it cannot.
package replica

// Local declares one field of replica-local state: what it Holds, and how byward stays right
// Across several replicas regardless; Across is OneReplica for state that cannot be served from
// several, whose part the PostgreSQL store, which is for several replicas, is refused beside.
type Local struct{ Holds, Across string }

// OneReplica is the Across of state that cannot be served from several replicas (ADR-0007 §4).
const OneReplica = "it cannot: the PostgreSQL store is refused beside it"
