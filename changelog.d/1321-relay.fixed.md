- **An HTTP upstream gets a well-formed query, and the client gets byward's request ID** ([#1321](https://github.com/byward-dev/byward/issues/1321)).
  A space or a non-ASCII byte in an HTTP/2 client's query is percent-encoded. An upstream's `X-Request-Id` is
  dropped. A token in the query is recognised under every name that PHP, `qs`, Rack or ASP.NET reads as
  `access_token`: byward drops it, or answers 400 when the request also has an `Authorization` header.
