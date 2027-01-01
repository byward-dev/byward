- **Gateway mode: small gaps at 2025-11-25 upstreams and in resource links closed** ([#1321](https://github.com/byward-dev/byward/issues/1321)).
  A call to a 2025-11-25 upstream, and a client's answer to an elicitation, carries its own query, not that of
  the user's client that opened the session. A session whose handshake byward answered itself is not used. A
  revoked caller's stream at such an upstream ends within 15 s, and a stream that ended because the deny list
  could not be read is opened again. A resource link can't name another upstream's resource that the caller's
  list holds.
