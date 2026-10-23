// devx-tokencheck core: free teaser call, x402 v2 pay-per-call ($0.01 USDC on Base), formatting.
// The wallet key is read from the environment by the caller and used only in-process to sign one
// EIP-3009 USDC authorization. It is never written to disk or sent anywhere.
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
export const DEFAULT_BASE_URL = 'https://tokencheck.madebydevx.com';
export const DEVX_PAY_TO = '0xe30c4544eC57ac44d8586eB49e49e267fc2d40DB';
export const BASE_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
export const BASE_NETWORK = 'eip155:8453';
export const MAX_PRICE_ATOMIC = 10000n; // $0.01
export const KEY_ENV_VARS = ['DEVX_PRIVATE_KEY', 'EVM_PRIVATE_KEY'];
export const CHAINS = ['base', 'ethereum', 'arbitrum', 'optimism', 'polygon', 'robinhood', 'solana'];
const ALIASES = { base: 'base', 8453: 'base', ethereum: 'ethereum', eth: 'ethereum', mainnet: 'ethereum', 1: 'ethereum', arbitrum: 'arbitrum', arb: 'arbitrum', 42161: 'arbitrum', optimism: 'optimism', op: 'optimism', 10: 'optimism', polygon: 'polygon', matic: 'polygon', pol: 'polygon', 137: 'polygon', robinhood: 'robinhood', rh: 'robinhood', 4663: 'robinhood', solana: 'solana', sol: 'solana' };
export const VERSION = '0.1.1';

export function normalizeChain(c) {
  if (c == null || c === '') return 'base';
  return ALIASES[String(c).trim().toLowerCase().replace(/^eip155:/, '')] ?? null;
}
export function isValidAddress(chain, a) {
  return chain === 'solana' ? /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a) : /^0x[0-9a-fA-F]{40}$/.test(a);
}

export function parseArgs(argv) {
  const o = { chain: 'base', json: false, pay: false, noPay: false, help: false, version: false, baseUrl: DEFAULT_BASE_URL, address: null, errors: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = (k) => { const eq = a.indexOf('='); if (eq > 0) return a.slice(eq + 1); const v = argv[++i]; if (v == null) o.errors.push(`${k} needs a value`); return v; };
    if (a === '--json') o.json = true;
    else if (a === '--pay') o.pay = true;
    else if (a === '--no-pay') o.noPay = true;
    else if (a === '-h' || a === '--help') o.help = true;
    else if (a === '-v' || a === '--version') o.version = true;
    else if (a === '--chain' || a.startsWith('--chain=') || a === '-c') o.chain = val('--chain');
    else if (a === '--base-url' || a.startsWith('--base-url=')) o.baseUrl = String(val('--base-url')).replace(/\/+$/, '');
    else if (a.startsWith('-')) o.errors.push(`unknown option ${a}`);
    else if (!o.address) o.address = a.trim();
    else o.errors.push(`unexpected argument ${a}`);
  }
  return o;
}

export function readKeyFromEnv(env = process.env) {
  for (const k of KEY_ENV_VARS) if (env[k]) return { name: k, value: env[k] };
  return null;
}

/** Refuse anything but exact / Base / USDC / DevX payee / <= $0.01. Returns the accepted requirement or throws. */
export function pickRequirement(pr) {
  const list = Array.isArray(pr?.accepts) ? pr.accepts : [];
  const ok = list.find((r) => {
    try {
      return r.scheme === 'exact' && r.network === BASE_NETWORK && String(r.asset).toLowerCase() === BASE_USDC.toLowerCase()
        && String(r.payTo).toLowerCase() === DEVX_PAY_TO.toLowerCase() && BigInt(r.amount) <= MAX_PRICE_ATOMIC && BigInt(r.amount) > 0n;
    } catch { return false; }
  });
  if (!ok) throw Object.assign(new Error('payment refused: the 402 did not ask for <= $0.01 USDC on Base to the DevX address'), { code: 'payment_refused' });
  return ok;
}

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64');
const unb64 = (s) => JSON.parse(Buffer.from(s, 'base64').toString('utf8'));

// Minimal EIP-712 signer for USDC TransferWithAuthorization (EIP-3009), on @noble/curves + @noble/hashes.
// The test suite checks the address and signature against viem byte for byte.
const hexToBytes = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));
const bytesToHex = (b) => '0x' + Buffer.from(b).toString('hex');
const kec = (b) => keccak_256(typeof b === 'string' ? new TextEncoder().encode(b) : b);
const word = (n) => hexToBytes(BigInt(n).toString(16).padStart(64, '0'));
const addrWord = (a) => hexToBytes(a.replace(/^0x/, '').toLowerCase().padStart(64, '0'));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
export function addressFromKey(pk) {
  const pub = secp256k1.getPublicKey(hexToBytes(pk), false).slice(1);
  const h = bytesToHex(kec(pub).slice(-20)).slice(2);
  const hh = bytesToHex(kec(h)).slice(2);
  return '0x' + [...h].map((c, i) => (parseInt(hh[i], 16) >= 8 ? c.toUpperCase() : c)).join('');
}
export function signTransferWithAuthorization(pk, domain, m) {
  const domainHash = kec(cat(kec('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'), kec(domain.name), kec(domain.version), word(domain.chainId), addrWord(domain.verifyingContract)));
  const structHash = kec(cat(kec('TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)'), addrWord(m.from), addrWord(m.to), word(m.value), word(m.validAfter), word(m.validBefore), hexToBytes(m.nonce)));
  const digest = kec(cat(new Uint8Array([0x19, 0x01]), domainHash, structHash));
  const sig = secp256k1.sign(digest, hexToBytes(pk), { prehash: false, format: 'recovered', lowS: true });
  // noble 'recovered' = [recovery, r(32), s(32)]; Ethereum wants r || s || v (27/28)
  return bytesToHex(cat(sig.slice(1, 65), new Uint8Array([27 + sig[0]])));
}

export async function buildPaymentHeader(pr, accepted, privateKey, now = Math.floor(Date.now() / 1000)) {
  const pk = privateKey.trim().startsWith('0x') ? privateKey.trim() : '0x' + privateKey.trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(pk)) throw Object.assign(new Error('the wallet key in the environment is not a 32-byte hex private key'), { code: 'invalid_key' });
  const from = addressFromKey(pk);
  const nonce = '0x' + Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(32))).toString('hex');
  const authorization = { from, to: accepted.payTo, value: String(accepted.amount), validAfter: String(now - 600), validBefore: String(now + Number(accepted.maxTimeoutSeconds || 300)), nonce };
  const domain = { name: accepted.extra?.name || 'USD Coin', version: accepted.extra?.version || '2', chainId: 8453, verifyingContract: accepted.asset };
  const signature = signTransferWithAuthorization(pk, domain, authorization);
  const payload = { x402Version: 2, resource: pr.resource, accepted, payload: { signature, authorization } };
  if (pr.extensions) payload.extensions = pr.extensions;
  return { header: b64(payload), payer: from };
}

async function getJson(fetchImpl, url, headers = {}, timeoutMs = 60000) {
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, { headers: { accept: 'application/json', 'user-agent': `devx-tokencheck-cli/${VERSION}`, ...headers }, signal: ctrl.signal });
    const body = await res.json().catch(() => null);
    return { res, body };
  } finally { clearTimeout(t); }
}

/** Free teaser (10/day per IP). Returns {kind:'free'|'exhausted'|'error', ...}. */
export async function freeCheck({ chain, address, baseUrl = DEFAULT_BASE_URL, fetchImpl = fetch }) {
  const qs = new URLSearchParams({ chain, address });
  const { res, body } = await getJson(fetchImpl, `${baseUrl}/v1/token/free?${qs}`);
  const quota = { limit: num(res.headers.get('x-free-limit')), remaining: num(res.headers.get('x-free-remaining')), reset: res.headers.get('x-free-reset') };
  if (res.status === 402) return { kind: 'exhausted', status: 402, body, quota };
  if (!res.ok) return { kind: 'error', status: res.status, body, quota };
  return { kind: 'free', status: res.status, body, quota };
}

/** Paid full report: GET verdict -> 402 -> guard -> sign -> retry with PAYMENT-SIGNATURE. */
export async function paidCheck({ chain, address, privateKey, baseUrl = DEFAULT_BASE_URL, fetchImpl = fetch }) {
  const url = `${baseUrl}/v1/token/verdict?${new URLSearchParams({ chain, address })}`;
  const first = await getJson(fetchImpl, url);
  if (first.res.status !== 402) return { kind: first.res.ok ? 'paid' : 'error', status: first.res.status, body: first.body, payment: null };
  const h = first.res.headers.get('payment-required');
  if (!h) throw Object.assign(new Error('402 without a PAYMENT-REQUIRED header'), { code: 'payment_failed' });
  const pr = unb64(h);
  const accepted = pickRequirement(pr);
  const { header, payer } = await buildPaymentHeader(pr, accepted, privateKey);
  const second = await getJson(fetchImpl, url, { 'PAYMENT-SIGNATURE': header }, 90000);
  let payment = null;
  const resp = second.res.headers.get('payment-response');
  if (resp) { try { const d = unb64(resp); payment = { transaction: d.transaction, payer: d.payer || payer, network: d.network, success: d.success }; } catch { /* ignore */ } }
  if (!second.res.ok) return { kind: 'error', status: second.res.status, body: second.body, payment, payer };
  return { kind: 'paid', status: second.res.status, body: second.body, payment, payer };
}

function num(v) { return v == null || v === '' ? null : Number(v); }

const ICON = { safe: 'SAFE', caution: 'CAUTION', danger: 'DANGER' };
export function formatHuman(out) {
  const r = out.body?.result ?? {};
  const L = [];
  const sym = r.token?.symbol ? `${r.token.symbol}${r.token.name ? ` (${r.token.name})` : ''}` : (r.token?.address || out.address);
  L.push(`DevX Token Check: ${sym} on ${r.chain || out.chain}`);
  L.push(`Verdict: ${ICON[r.verdict] || String(r.verdict).toUpperCase()}  risk ${r.risk_score}/100  confidence ${r.confidence}${r.grade ? `  grade ${r.grade}` : ''}`);
  if (r.one_liner) L.push(r.one_liner);
  const flags = Object.entries(r.flags || {}).filter(([, v]) => v === true).map(([k]) => k);
  L.push(`Flags: ${flags.length ? flags.join(', ') : 'none'}`);
  const hp = r.honeypot || {};
  if (hp.performed) {
    const tax = hp.buy_tax_pct != null || hp.sell_tax_pct != null ? `  tax buy ${hp.buy_tax_pct ?? '?'}% / sell ${hp.sell_tax_pct ?? '?'}%` : '';
    L.push(`Simulated trade: buy ${hp.buy_ok ? 'ok' : 'FAILED'}, sell ${hp.sell_ok ? 'ok' : 'FAILED'}${tax}`);
  }
  if (r.liquidity?.total_usd != null) L.push(`Liquidity: $${Math.round(r.liquidity.total_usd).toLocaleString('en-US')}`);
  const reasons = Array.isArray(r.reasons) ? r.reasons : [];
  if (reasons.length) { L.push('Reasons:'); for (const x of reasons) L.push(`  [${x.severity}] ${x.message}`); }
  if (out.kind === 'free') {
    const more = r.reasons_total && r.reasons_total > reasons.length ? ` (${r.reasons_total - reasons.length} more reasons in the paid report)` : '';
    if (out.quota?.limit != null) L.push(`Free ${r.tier === 'free_teaser' ? 'teaser' : 'check'}${more}. Quota: ${out.quota.remaining ?? '?'}/${out.quota.limit} left today (resets ${out.quota.reset ?? 'at 00:00 UTC'}).`);
    else L.push(`Free ${r.tier === 'free_teaser' ? 'teaser' : 'check'}${more} (no quota used).`);
    if (Array.isArray(r.withheld) && r.withheld.length) L.push(`Full report ($0.01, --pay) adds: ${r.withheld.join(', ')}.`);
  } else if (out.kind === 'paid') {
    L.push(out.payment?.transaction ? `Paid $0.01 USDC on Base, tx ${out.payment.transaction}` : 'Paid report.');
  }
  if (out.body?.page_url) L.push(`Report page: ${out.body.page_url}`);
  L.push('Informational only, not financial advice.');
  return L.join('\n');
}
