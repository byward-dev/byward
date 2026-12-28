"""The Python SDK client (mcp, pinned in requirements.txt) signing in through byward as a
pre-registered static client, refreshing its access token and calling the upstream's tool.

Usage: python client.py <MCP URL> <client ID> <callback port> <text> [<credentials file>]
The credentials file is JSON: {"method": "client_secret_basic" or "client_secret_post", "secret":
...} for a client with a secret, or {"jwk": <private ES256 JWK>, ...} for private_key_jwt.
Without one the client is public.
It prints "Please navigate to: <URL>" on stderr; the Go test plays the browser and requests the
callback, and "RESULT: <text>" on stdout once the tool answered.

It uses mcp.client.oauth, which replaces the deprecated OAuthClientProvider (mcp 2.4.0).
"""

import asyncio
import json
import sys
import time
import uuid

import httpx2
import jwt
from mcp import ClientSession
from mcp.client.oauth import BrowserAuth, RegisteredClient, ServerSettings
from mcp.client.streamable_http import streamable_http_client

MCP_URL, CLIENT_ID, PORT, TEXT = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
REDIRECT = f"http://127.0.0.1:{PORT}/callback"
CREDENTIALS = json.load(open(sys.argv[5])) if len(sys.argv) > 5 else {}


def assertion_provider():
    """The private_key_jwt signer, or None. The SDK calls it with the audience to use, the
    authorization server's issuer, before each token request (code exchange and refresh)."""
    if "jwk" not in CREDENTIALS:
        return None
    key = jwt.PyJWK(CREDENTIALS["jwk"])

    async def sign(audience: str) -> str:
        now = int(time.time())
        claims = {"iss": CLIENT_ID, "sub": CLIENT_ID, "aud": audience, "iat": now, "exp": now + 60, "jti": uuid.uuid4().hex}
        return jwt.encode(claims, key.key, algorithm="ES256", headers={"kid": CREDENTIALS["jwk"]["kid"]})

    return sign


async def show_authorization_url(start_url: str) -> None:
    """The SDK hands its own loopback URL, which redirects to the authorization URL: print that."""
    async with httpx2.AsyncClient(follow_redirects=False) as client:
        response = await client.get(start_url)
    print(f"Please navigate to: {response.headers['location']}", file=sys.stderr, flush=True)


async def main() -> None:
    # The issuer the client is registered with, as the MCP server's metadata names it.
    discovery = await BrowserAuth("python-sdk-real-client").for_server(MCP_URL).discover()
    client = RegisteredClient(
        issuer=discovery.authorization_server.issuer,
        client_id=CLIENT_ID,
        client_secret=CREDENTIALS.get("secret"),
        token_endpoint_auth_method=CREDENTIALS.get("method"),
        assertion_provider=assertion_provider(),
    )
    # byward's static client registered this exact redirect URI, with no {issuer_hash}.
    settings = ServerSettings(client=client, redirect_uri=REDIRECT, allow_fixed_redirect_uri=True)
    browser = BrowserAuth("python-sdk-real-client", server_settings={MCP_URL: settings}, open_url=show_authorization_url)
    async with httpx2.AsyncClient(auth=browser) as http_client:
        async with streamable_http_client(MCP_URL, http_client=http_client) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                # The access token has expired: the SDK refreshes it before its next request.
                auth = browser.for_server(MCP_URL)
                tokens = await auth.get_tokens()
                await auth.set_tokens(tokens.model_copy(update={"expires_at": time.time() - 1}))
                result = await session.call_tool("echo", {"text": TEXT})
                print(f"RESULT: {result.content[0].text}", flush=True)


asyncio.run(main())
