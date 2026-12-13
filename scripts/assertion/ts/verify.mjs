// Contract test (ADR-0016 §8): an upstream on the TypeScript SDK's requireBearerAuth, with the
// verifier docs/reference/identity-assertion.md shows, accepts the proxy's assertion and refuses one
// for another audience, an expired one and one signed with another key. When the fixture also holds
// ML-DSA assertions (jwks-ml-dsa.json and tokens-ml-dsa.json, #817), the same cases run against the
// ML-DSA key set with the ML-DSA algorithms.
//   node verify.mjs <fixture dir>   (scripts/assertion/run.sh)
import { existsSync, readFileSync } from 'node:fs';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { InvalidTokenError } from '@modelcontextprotocol/sdk/server/auth/errors.js';

const dir = process.argv[2];
const read = (name) => JSON.parse(readFileSync(`${dir}/${name}`, 'utf8'));

function bearerAuth(jwks, f, algorithms) {
  // --- the docs' example ---
  // jwks: the proxy's /.well-known/jwks.json (createRemoteJWKSet fetches and caches it instead).
  const keys = createLocalJWKSet(jwks);
  const verifier = {
    async verifyAccessToken(token) {
      try {
        const { payload } = await jwtVerify(token, keys, {
          algorithms, // ['ES256']
          typ: 'at+jwt',
          issuer: f.issuer, // the proxy's public origin
          audience: f.audience, // this upstream's URL exactly as the proxy's BYWARD_UPSTREAM_URL says
          clockTolerance: 30,
        });
        return { token, clientId: payload.client_id, scopes: [], expiresAt: payload.exp, extra: { sub: payload.sub, roles: payload.roles } };
      } catch (e) {
        throw new InvalidTokenError(e.message);
      }
    },
  };
  const auth = requireBearerAuth({ verifier });
  // --- end of the example ---
  return auth;
}

async function call(auth, token) {
  let status = 200;
  let info;
  const req = { headers: { authorization: `Bearer ${token}` } };
  const res = { set() { return this; }, status(c) { status = c; return this; }, json() { return this; } };
  await auth(req, res, () => { info = req.auth; });
  return { status, info };
}

let failed = 0;
async function cases(label, jwksFile, tokensFile, algorithms) {
  const f = read(tokensFile);
  const auth = bearerAuth(read(jwksFile), f, algorithms);
  const ok = await call(auth, f.valid);
  if (ok.status !== 200 || ok.info?.extra?.sub !== f.subject || ok.info?.clientId !== f.client_id) {
    console.error(`FAIL ${label} valid assertion:`, ok.status, ok.info);
    failed++;
  } else {
    console.log(`ok   ${label} valid assertion accepted`);
  }
  for (const name of ['wrong_audience', 'expired', 'other_key']) {
    if (!f[name]) {
      console.error(`FAIL ${label} ${name}: missing from ${tokensFile}`);
      failed++;
      continue;
    }
    const r = await call(auth, f[name]);
    if (r.status !== 401) {
      console.error(`FAIL ${label} ${name}: status ${r.status}, want 401`);
      failed++;
    } else {
      console.log(`ok   ${label} ${name} refused`);
    }
  }
}
await cases('ES256', 'jwks.json', 'tokens.json', ['ES256']);
if (existsSync(`${dir}/tokens-ml-dsa.json`)) {
  await cases('ML-DSA', 'jwks-ml-dsa.json', 'tokens-ml-dsa.json', ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);
} else {
  console.log('skip ML-DSA cases: no tokens-ml-dsa.json in the fixture');
}
process.exit(failed ? 1 : 0);
