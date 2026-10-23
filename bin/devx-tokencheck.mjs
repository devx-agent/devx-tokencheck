#!/usr/bin/env node
import { parseArgs, normalizeChain, isValidAddress, readKeyFromEnv, freeCheck, paidCheck, formatHuman, CHAINS, KEY_ENV_VARS, VERSION } from '../lib.mjs';

const HELP = `devx-tokencheck ${VERSION} - token safety / honeypot / rug check from the terminal (Made by DevX)

Usage: npx devx-tokencheck <token-address> [--chain base] [--json] [--pay | --no-pay]

  --chain, -c   ${CHAINS.join(' | ')} (default base; aliases eth, arb, op, sol, chain ids)
  --json        print the service's JSON (plus cli metadata) instead of text
  --pay         skip the free tier and buy the full report: $0.01 USDC on Base via x402
  --no-pay      never pay, even when the free quota is used up
  --base-url    override https://tokencheck.madebydevx.com

Free: 10 teaser checks per UTC day per IP (verdict, risk score, flags, top 3 reasons).
Paid: set ${KEY_ENV_VARS.join(' or ')} to a wallet key holding a little USDC on Base (no ETH needed).
With a key set, the CLI pays automatically when the free quota is used up; use --no-pay to stop that.
The key is only used in this process to sign one USDC authorization for at most $0.01 to the DevX
address; it is never stored or sent. Exit codes: 0 safe, 1 caution, 2 danger, 3 error, 4 quota out/no key.`;

const o = parseArgs(process.argv.slice(2));
if (o.version) { console.log(VERSION); process.exit(0); }
if (o.help || (!o.address && !o.errors.length)) { console.log(HELP); process.exit(o.help ? 0 : 3); }
const fail = (code, message, extra = {}) => {
  if (o.json) console.log(JSON.stringify({ ok: false, error: code, message, ...extra }, null, 2));
  else console.error(`devx-tokencheck: ${message}`);
  process.exit(extra.exit ?? 3);
};
if (o.errors.length) fail('invalid_input', o.errors.join('; ') + ' (see --help)');
const chain = normalizeChain(o.chain);
if (!chain) fail('invalid_input', `unsupported chain "${o.chain}"; use one of ${CHAINS.join(', ')}`);
if (!isValidAddress(chain, o.address)) fail('invalid_input', `"${o.address}" is not a valid ${chain} token address`);
const key = o.noPay ? null : readKeyFromEnv();
if (o.pay && o.noPay) fail('invalid_input', '--pay and --no-pay together');
if (o.pay && !key) fail('payment_not_configured', `--pay needs a wallet key in ${KEY_ENV_VARS.join(' or ')}`);

const done = (out) => {
  const v = out.body?.result?.verdict;
  if (o.json) console.log(JSON.stringify({ ok: true, cli: { version: VERSION, source: out.kind, chain, address: o.address, quota: out.quota ?? null, payment: out.payment ?? null }, ...out.body }, null, 2));
  else console.log(formatHuman({ ...out, chain, address: o.address }));
  process.exit(v === 'safe' ? 0 : v === 'caution' ? 1 : v === 'danger' ? 2 : 3);
};
const pay = async (why) => {
  if (!o.json && why) console.error(why);
  const out = await paidCheck({ chain, address: o.address, privateKey: key.value, baseUrl: o.baseUrl });
  if (out.kind !== 'paid') {
    const hint = out.status === 402 && out.payer ? ` Nothing was charged. Check that ${out.payer} holds at least 0.01 USDC on Base.` : '';
    fail(out.status === 402 ? 'payment_failed' : 'http_error', (out.body?.message || out.body?.error || `HTTP ${out.status}`) + hint, { status: out.status, payer: out.payer ?? null, details: out.body });
  }
  done(out);
};

try {
  if (o.pay) await pay();
  const f = await freeCheck({ chain, address: o.address, baseUrl: o.baseUrl });
  if (f.kind === 'free') done(f);
  if (f.kind === 'exhausted') {
    if (key) await pay(`Free quota used up (resets ${f.quota?.reset ?? '00:00 UTC'}); paying $0.01 USDC on Base from ${key.name} wallet...`);
    fail('free_quota_exhausted', `free quota used up (resets ${f.quota?.reset ?? '00:00 UTC'}). Pay $0.01 per check: set ${KEY_ENV_VARS.join(' or ')} and rerun, or use https://tokencheck.madebydevx.com`, { exit: 4, quota: f.quota });
  }
  fail('http_error', f.body?.message || f.body?.error || `HTTP ${f.status}`, { status: f.status, details: f.body });
} catch (e) {
  fail(e.code || 'network_error', String(e?.message || e));
}
