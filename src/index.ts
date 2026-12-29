import { createHash } from 'node:crypto';
import type { BetterAuthPlugin } from 'better-auth';
import { APIError, createAuthMiddleware } from 'better-auth/api';
import { clientIp, type IpSource } from './client-ip.ts';

export type { IpSource };

export type LoginLlamaOptions = {
  /** Defaults to `process.env.LOGINLLAMA_API_KEY`. */
  apiKey?: string;
  /**
   * Refuse the sign-in at this score or above (0 to 10), instead of following
   * LoginLlama's `recommended_action`, which refuses at 8 and up.
   */
  blockAt?: number;
  /**
   * What to do when LoginLlama recommends a step up (a score of 6 or 7).
   * 'allow' (the default) lets them in, and LoginLlama emails the user.
   * 'refuse' fails the password sign-in with code LOGINLLAMA_STEP_UP, so your
   * sign-in page can offer a magic link or an emailed code instead.
   */
  stepUp?: 'allow' | 'refuse';
  /**
   * Where the visitor's IP address comes from: 'vercel', 'cloudflare', 'fly',
   * `{ header }` for one your proxy overwrites, or `{ trustedProxies }` to
   * count X-Forwarded-For from the right. Without it the address is worked out
   * from the host and the forwarding headers, and the dashboard says when that
   * was a guess.
   */
  ipSource?: IpSource;
};

type Outcome = 'pending' | 'success' | 'failed';
type Action = 'allow' | 'step_up' | 'deny';
type LoginCheck = {
  risk_score: number;
  risk_codes: string[];
  recommended_action?: Action;
};

// The API's ladder, for an API too old to send recommended_action.
const actionFor = (result: LoginCheck): Action =>
  result.recommended_action ??
  (result.risk_score >= 8
    ? 'deny'
    : result.risk_score >= 6
      ? 'step_up'
      : 'allow');

const isTimeZone = (value: string) => {
  try {
    new Intl.DateTimeFormat('en-GB', { timeZone: value });
    return true;
  } catch {
    return false;
  }
};

/**
 * The device id and time zone that `collectClientContext()` from
 * `loginllama/browser` puts in the X-LoginLlama-Client header. It comes from
 * the browser, so anything malformed is dropped: the API would refuse a bad
 * time zone, and a refused check fails open.
 */
function clientContext(headers: Headers | undefined) {
  let raw: unknown;
  try {
    raw = JSON.parse(headers?.get('x-loginllama-client') ?? '');
  } catch {
    return {};
  }
  const { device_id, timezone } = (raw ?? {}) as Record<string, unknown>;
  return {
    device_id:
      typeof device_id === 'string' && device_id && device_id.length <= 128
        ? device_id
        : undefined,
    timezone:
      typeof timezone === 'string' &&
      timezone.length <= 64 &&
      isTimeZone(timezone)
        ? timezone
        : undefined
  };
}

/**
 * The request without the cookie that lets a remembered device skip the
 * `twoFactor` plugin's second factor. Only this sign-in is affected: the
 * browser keeps the cookie.
 */
function forgetDevice(headers: Headers | undefined) {
  const cookies = (headers?.get('cookie') ?? '').split(/;\s*/);
  return new Headers({
    cookie: cookies
      .filter((cookie) => !/^[^=]*\btrust_device=/.test(cookie))
      .join('; ')
  });
}

const SIGN_IN = '/sign-in/email';
const CHECK_URL = 'https://loginllama.app/api/v1/login/check';

export const loginLlama = ({
  apiKey = process.env.LOGINLLAMA_API_KEY,
  blockAt,
  stepUp = 'allow',
  ipSource
}: LoginLlamaOptions = {}) => {
  if (!apiKey) {
    throw new Error(
      'better-auth-loginllama: set LOGINLLAMA_API_KEY or pass { apiKey }. Get a free key at https://loginllama.app/signup'
    );
  }

  // Fails open: an outage, on our side or yours, must never lock people out.
  async function check(
    email: string,
    headers: Headers | undefined,
    outcome: Outcome,
    sessionId?: string
  ): Promise<LoginCheck | null> {
    const response = await fetch(CHECK_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/vnd.api+json',
        'X-API-KEY': apiKey!,
        'X-LOGINLLAMA-SOURCE': 'better-auth-loginllama'
      },
      body: JSON.stringify({
        identity_key: email,
        ...clientIp(headers, ipSource),
        user_agent: headers?.get('user-agent') ?? undefined,
        authentication_outcome: outcome,
        ...clientContext(headers),
        // Hashed, so a live session token never leaves your server.
        session_id: sessionId
          ? createHash('sha256').update(sessionId).digest('hex')
          : undefined
      }),
      signal: AbortSignal.timeout(2000)
    }).catch(() => null);

    if (!response?.ok) return null;
    return (await response.json()).data.attributes;
  }

  const isSignIn = (ctx: { path?: string }) => ctx.path === SIGN_IN;

  return {
    id: 'loginllama',
    hooks: {
      before: [
        {
          matcher: isSignIn,
          handler: createAuthMiddleware(async (ctx) => {
            const result = await check(ctx.body?.email, ctx.headers, 'pending');
            if (!result) return;
            const action = actionFor(result);
            const refuse =
              blockAt === undefined
                ? action === 'deny'
                : result.risk_score >= blockAt;
            if (refuse) {
              throw new APIError('FORBIDDEN', {
                message:
                  'This sign-in looks risky. Try again from a trusted device.',
                code: 'LOGINLLAMA_RISKY_SIGN_IN'
              });
            }
            if (action === 'step_up' && stepUp === 'refuse') {
              throw new APIError('FORBIDDEN', {
                message:
                  'We need to check it is you. Sign in with a link or code sent to your email.',
                code: 'LOGINLLAMA_STEP_UP'
              });
            }
            if (action === 'step_up') {
              return { context: { headers: forgetDevice(ctx.headers) } };
            }
          })
        }
      ],
      // Reporting the outcome is how LoginLlama learns each user's usual
      // devices and places, so the next score is better.
      after: [
        {
          matcher: isSignIn,
          handler: createAuthMiddleware(async (ctx) => {
            const failed = ctx.context.returned instanceof APIError;
            await check(
              ctx.body?.email,
              ctx.headers,
              failed ? 'failed' : 'success',
              ctx.context.newSession?.session.id
            );
          })
        }
      ]
    }
  } satisfies BetterAuthPlugin;
};
