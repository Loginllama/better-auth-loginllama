import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';
import { betterAuth } from 'better-auth';
import { twoFactor } from 'better-auth/plugins';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { loginLlama } from './index.ts';

// Stands in for the LoginLlama API: answers with `score`, records each call.
let score = 0;
let action: string | undefined;
let calls: {
  authentication_outcome: string;
  ip_address?: string;
  ip_address_source?: string;
  device_id?: string;
  timezone?: string;
  session_id?: string;
}[] = [];
const realFetch = globalThis.fetch;
let source: string | null = null;
globalThis.fetch = async (input, init) => {
  if (String(input).startsWith('https://loginllama.app/')) {
    source = new Headers(init?.headers).get('x-loginllama-source');
    calls.push(JSON.parse(String(init?.body)));
    return Response.json({
      data: {
        attributes: {
          risk_score: score,
          risk_codes: [],
          ...(action ? { recommended_action: action } : {})
        }
      }
    });
  }
  return realFetch(input, init);
};

const auth = betterAuth({
  secret: 'test-secret-that-is-long-enough-for-better-auth',
  baseURL: 'http://localhost:3000',
  database: memoryAdapter({
    user: [],
    session: [],
    account: [],
    verification: []
  }),
  emailAndPassword: { enabled: true },
  plugins: [loginLlama({ apiKey: 'test-key' })]
});

const credentials = {
  email: 'ada@example.test',
  password: 'correct-horse-battery'
};
await auth.api.signUpEmail({ body: { ...credentials, name: 'Ada' } });

// Through the HTTP handler, so each test sees what a browser would.
const signIn = (
  password = credentials.password,
  extraHeaders: Record<string, string> = {},
  handler = auth.handler
) =>
  handler(
    new Request('http://localhost:3000/api/auth/sign-in/email', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        // The visitor wrote the first entry. The proxy added the second.
        'x-forwarded-for': '198.51.100.9, 203.0.113.7',
        ...extraHeaders
      },
      body: JSON.stringify({ email: credentials.email, password })
    })
  );

beforeEach(() => {
  score = 0;
  action = undefined;
  calls = [];
});

test('sends the device and time zone from the browser on both calls', async () => {
  await signIn(credentials.password, {
    'x-loginllama-client': '{"device_id":"tm_abc","timezone":"Europe/London"}'
  });
  for (const call of calls) {
    assert.equal(call.device_id, 'tm_abc');
    assert.equal(call.timezone, 'Europe/London');
  }
});

test('drops a time zone the API would refuse', async () => {
  await signIn(credentials.password, {
    'x-loginllama-client': '{"timezone":"Not/AZone"}'
  });
  assert.equal(calls[0].timezone, undefined);
});

test('sends the new session, hashed, with the success report', async () => {
  await signIn();
  assert.equal(calls[0].session_id, undefined);
  assert.match(calls[1].session_id ?? '', /^[0-9a-f]{64}$/);
});

test('refuses a sign-in the API says to deny', async () => {
  score = 7;
  action = 'deny';
  const response = await signIn();
  assert.equal(response.status, 403);
});

test('lets a step-up sign-in through by default', async () => {
  score = 6;
  action = 'step_up';
  const response = await signIn();
  assert.equal(response.status, 200);
});

test('asks a remembered device for its second factor on a step-up', async () => {
  const secured = betterAuth({
    ...auth.options,
    database: memoryAdapter({
      user: [],
      session: [],
      account: [],
      verification: [],
      twoFactor: []
    }),
    plugins: [
      twoFactor({ skipVerificationOnEnable: true }),
      loginLlama({ apiKey: 'test-key' })
    ]
  });
  let jar = '';
  // Keeps cookies between requests, as a browser does.
  const post = async (path: string, body: object) => {
    const response = await secured.handler(
      new Request(`http://localhost:3000/api/auth${path}`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'http://localhost:3000',
          cookie: jar
        },
        body: JSON.stringify(body)
      })
    );
    const cookies = new Map(
      jar
        .split('; ')
        .filter(Boolean)
        .map((cookie) => cookie.split('=', 2) as [string, string])
    );
    for (const cookie of response.headers.getSetCookie()) {
      const [name, value] = cookie.split(';')[0].split('=', 2);
      if (value) cookies.set(name, value);
      else cookies.delete(name);
    }
    jar = [...cookies].map((pair) => pair.join('=')).join('; ');
    assert.equal(response.status, 200, `${path} ${response.status}`);
    return response.json();
  };
  const { password } = credentials;

  await post('/sign-up/email', { ...credentials, name: 'Ada' });
  const { backupCodes } = await post('/two-factor/enable', { password });
  await post('/sign-out', {});
  await post('/sign-in/email', credentials);
  await post('/two-factor/verify-backup-code', {
    code: backupCodes[0],
    trustDevice: true
  });
  await post('/sign-out', {});

  const remembered = await post('/sign-in/email', credentials);
  assert.equal(remembered.twoFactorRedirect, undefined);
  await post('/sign-out', {});

  score = 6;
  action = 'step_up';
  const risky = await post('/sign-in/email', credentials);
  assert.equal(risky.twoFactorRedirect, true);
});

test('refuses a step-up sign-in when asked to', async () => {
  const strict = betterAuth({
    secret: 'test-secret-that-is-long-enough-for-better-auth',
    baseURL: 'http://localhost:3000',
    database: memoryAdapter({
      user: [],
      session: [],
      account: [],
      verification: []
    }),
    emailAndPassword: { enabled: true },
    plugins: [loginLlama({ apiKey: 'test-key', stepUp: 'refuse' })]
  });
  await strict.api.signUpEmail({ body: { ...credentials, name: 'Ada' } });
  score = 6;
  action = 'step_up';
  calls = [];

  const response = await signIn(credentials.password, {}, strict.handler);
  assert.equal(response.status, 403);
  assert.equal((await response.json()).code, 'LOGINLLAMA_STEP_UP');
});

test('lets a low-risk sign-in through and reports success', async () => {
  const response = await signIn();
  assert.equal(response.status, 200);
  assert.deepEqual(
    calls.map((c) => c.authentication_outcome),
    ['pending', 'success']
  );
  assert.equal(calls[0].ip_address, '203.0.113.7');
  assert.equal(calls[0].ip_address_source, 'guessed');
});

test('refuses a sign-in at the block threshold', async () => {
  score = 8;
  const response = await signIn();
  assert.equal(response.status, 403);
  assert.equal((await response.json()).code, 'LOGINLLAMA_RISKY_SIGN_IN');
});

test('reports a wrong password as failed', async () => {
  const response = await signIn('wrong-password');
  assert.equal(response.status, 401);
  assert.deepEqual(
    calls.map((c) => c.authentication_outcome),
    ['pending', 'failed']
  );
});

test('fails open when LoginLlama is unreachable', async () => {
  const mocked = globalThis.fetch;
  globalThis.fetch = async () => {
    throw new TypeError('fetch failed');
  };
  try {
    assert.equal((await signIn()).status, 200);
  } finally {
    globalThis.fetch = mocked;
  }
});

test('refuses to start without an API key', () => {
  const saved = process.env.LOGINLLAMA_API_KEY;
  delete process.env.LOGINLLAMA_API_KEY;
  try {
    assert.throws(() => loginLlama(), /LOGINLLAMA_API_KEY/);
  } finally {
    if (saved) process.env.LOGINLLAMA_API_KEY = saved;
  }
});

test('tells LoginLlama which integration sent the check', async () => {
  await signIn();
  assert.equal(source, 'better-auth-loginllama');
});

test('lets a sign-in through just below the block threshold', async () => {
  score = 7;
  assert.equal((await signIn()).status, 200);
});

test('fails open when LoginLlama answers with an error', async () => {
  const mocked = globalThis.fetch;
  globalThis.fetch = async () => new Response('down', { status: 503 });
  try {
    assert.equal((await signIn()).status, 200);
  } finally {
    globalThis.fetch = mocked;
  }
});
