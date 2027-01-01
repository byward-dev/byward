- **An upstream's answer is never taken for byward's own refusal when a call crosses replicas** ([#1307](https://github.com/byward-dev/byward/issues/1307)).
  With several replicas, an upstream that ended a call in the words byward uses for an expired `requestState` or an
  unavailable upstream had its call recorded as a failure, for an expired one without its upstream. The answer now says
  whose it is in a field of its own. While v0.10 and v0.11 replicas run together, a v0.10 replica gives the client the
  right answer, but records byward's own refusal as a success, and the outcome of a call that a v0.10 replica holds is
  still told by its text.
