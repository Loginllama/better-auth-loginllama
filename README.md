# better-auth-loginllama

A [Better Auth](https://www.better-auth.com) plugin that scores every sign-in for
risk and refuses the dangerous ones before a session exists.

Better Auth checks the password. It does not ask whether the login looks right. A
correct password from a Tor exit node, a country the user has never been to, or a
bot that has just tried four thousand other accounts still gets a session. This
plugin asks [LoginLlama](https://loginllama.app/?utm_source=npm&utm_medium=readme&utm_campaign=better-auth-loginllama) first.

```bash
npm install better-auth-loginllama
```

```ts
import { betterAuth } from 'better-auth';
import { loginLlama } from 'better-auth-loginllama';

export const auth = betterAuth({
  emailAndPassword: { enabled: true },
  plugins: [loginLlama()]
});
```

Set `LOGINLLAMA_API_KEY` in your environment. The first 1,000 checks are
free: [get a key](https://loginllama.app/signup?utm_source=npm&utm_medium=readme&utm_campaign=better-auth-loginllama).

## What it does

On every email and password sign-in, before Better Auth creates the session, the
plugin sends the email, IP address and user agent to LoginLlama. It gets back a
score from 0 to 10 and reason codes such as `known_tor_exit_node`, `known_vpn`,
`impossible_travel_detected`, `new_login_location` and `known_bot`, and a
`recommended_action`. When it says `deny` (8 and above) the sign-in fails with a
`403` and the error code `LOGINLLAMA_RISKY_SIGN_IN`.

After the sign-in it reports whether the password was right. That is how
LoginLlama learns each user's usual devices and places, and why the scores get
sharper over time. Each attempt shows up in the
[dashboard](https://loginllama.app/account/dashboard?utm_source=npm&utm_medium=readme&utm_campaign=better-auth-loginllama) with its score and reasons.

If LoginLlama is down or takes longer than two seconds, the sign-in goes through.
A fraud check should never lock your users out.

## Options

```ts
loginLlama({
  apiKey: process.env.LOGINLLAMA_API_KEY, // the default
  ipSource: undefined, // worked out for you, see "Where the IP address comes from"
  stepUp: 'allow', // or 'refuse' for a score of 6 or 7
  blockAt: undefined // set a score to refuse at instead of following LoginLlama
});
```

By default the plugin follows LoginLlama's `recommended_action`: it refuses
`deny` and lets the rest through. For a score of 6 or 7 LoginLlama recommends a
step up. With `stepUp: 'refuse'` the password sign-in fails with
`LOGINLLAMA_STEP_UP`, so your page can offer a magic link or an emailed code
instead. Users with Better Auth's `twoFactor` plugin are asked for their second
factor either way, even on a device they chose to trust.

## Where the IP address comes from

You don't have to set anything. On Vercel, Fly.io and Cloudflare Workers the
plugin reads the header the host always overwrites. Anywhere else it takes the
nearest public address in `X-Forwarded-For`, reading from the right, and looks
past Cloudflare if that is what it finds. A visitor can only add entries on the
left, so behind a proxy they can't choose the address you see.

That second case is a guess, and it is wrong if you run two public proxies, or
no proxy at all. The LoginLlama dashboard tells you when it is guessing. To
settle it, set `ipSource`:

| `ipSource`              | Reads                                                  |
| ----------------------- | ------------------------------------------------------ |
| `'vercel'`              | `x-real-ip`                                            |
| `'cloudflare'`          | `cf-connecting-ip`                                     |
| `'fly'`                 | `fly-client-ip`                                        |
| `{ header: 'x-my-ip' }` | a header your own proxy overwrites                     |
| `{ trustedProxies: 1 }` | `x-forwarded-for`, that many entries in from the right |

Version 1.1 and earlier used the first entry of `X-Forwarded-For`. The visitor
writes that entry, so an attacker could claim to sign in from anywhere.

## Send the device and time zone

The plugin reads the browser's device id and time zone from the
`X-LoginLlama-Client` header. They tell apart two laptops running Chrome on
Windows, and catch a VPN no list knows. Add the header on the client:

```ts
import { collectClientContext } from 'loginllama/browser';

await authClient.signIn.email(
  { email, password },
  { headers: { 'X-LoginLlama-Client': await collectClientContext() } }
);
```

The plugin also sends a SHA-256 hash of the new session's id, so later events
can be joined to the sign-in.

## Show the error

```ts
const { error } = await authClient.signIn.email({ email, password });
if (error?.code === 'LOGINLLAMA_RISKY_SIGN_IN') {
  // Don't say why. Offer a password reset or a support link.
}
if (error?.code === 'LOGINLLAMA_STEP_UP') {
  // Offer a magic link or an emailed code.
}
```

## Requirements

Better Auth 1.6 or newer, Node 22.18 or newer. The plugin uses `fetch` and has no
other dependencies.

## Links

- [Full guide: login risk scoring for Better Auth](https://loginllama.app/blog/better-auth-login-risk-scoring?utm_source=npm&utm_medium=readme&utm_campaign=better-auth-loginllama)
- [LoginLlama docs](https://loginllama.app/docs?utm_source=npm&utm_medium=readme&utm_campaign=better-auth-loginllama)
- [Free IP reputation checker](https://loginllama.app/tools/ip-reputation-checker?utm_source=npm&utm_medium=readme&utm_campaign=better-auth-loginllama)

## Licence

MIT
