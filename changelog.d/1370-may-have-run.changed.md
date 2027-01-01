- **A client is no longer told to call again when a resumed call may have run** ([#1370](https://github.com/byward-dev/byward/issues/1370)).
  With one replica or several, a resumed tool call that fails after its answer was sent, such as one whose upstream
  breaks off, says "the call may have run: check before calling again", no longer "try again later". The hint of
  a spent, expired or unreadable `requestState` says to check first, too. The code (`-32602`) and `data.reason`
  are unchanged.
