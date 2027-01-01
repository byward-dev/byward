- **Small gaps in the host, client ID, token exchange, doctor and trace export checks closed** ([#1321](https://github.com/byward-dev/byward/issues/1321)).
  A client ID byward can't have issued no longer reads as a store failure with PostgreSQL. A `Host` with two
  ports is refused. A token exchange answered with the very token byward sent is refused. `byward doctor`
  fetches the assertion keys only from the public URL's own address, and fails when the discovery document
  names another. A failed trace export is logged by its cause, without the endpoint's path or what the
  collector or an environment proxy answered.
