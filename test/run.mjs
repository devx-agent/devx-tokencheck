// Tests: unit + CLI against a local mock server + live production calls (free tier, and an unfunded paid attempt: no money moves).
import http from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import * as L from '../lib.mjs';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { verifyTypedData } from 'viem';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'devx-tokencheck.mjs');
let pass = 0, failn = 0;
const t = (name, cond, extra) => { if (cond) pass++; else { failn++; console.log('FAIL', name, extra ?? ''); } };
const LIVE = process.env.SKIP_LIVE !== '1';
const TOKEN = '0x532f27101965dd16442E59d40670FaF5eBB142E4';
const TYPES = { TransferWithAuthorization: [{ name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' }] };

// ---- unit
t('chain default', L.normalizeChain(undefined) === 'base');
t('chain alias', L.normalizeChain('eth') === 'ethereum' && L.normalizeChain('eip155:42161') === 'arbitrum' && L.normalizeChain('sol') === 'solana');
t('chain bad', L.normalizeChain('doge') === null);
t('evm addr', L.isValidAddress('base', TOKEN) && !L.isValidAddress('base', '0x123'));
t('sol addr', L.isValidAddress('solana', 'DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263') && !L.isValidAddress('solana', TOKEN));
const a1 = L.parseArgs([TOKEN, '--chain', 'arb', '--json', '--pay']);
t('args', a1.address === TOKEN && a1.chain === 'arb' && a1.json && a1.pay && !a1.errors.length);
t('args eq', L.parseArgs(['--chain=sol', 'X']).chain === 'sol');
t('args unknown', L.parseArgs([TOKEN, '--foo']).errors.length === 1);
t('key env order', L.readKeyFromEnv({ EVM_PRIVATE_KEY: 'b', DEVX_PRIVATE_KEY: 'a' }).name === 'DEVX_PRIVATE_KEY' && L.readKeyFromEnv({}) === null);
const goodReq = { scheme: 'exact', network: L.BASE_NETWORK, asset: L.BASE_USDC, payTo: L.DEVX_PAY_TO, amount: '10000', maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } };
t('pick ok', L.pickRequirement({ accepts: [goodReq] }) === goodReq);
for (const [n, bad] of [['payTo', { payTo: '0x' + '1'.repeat(40) }], ['amount', { amount: '10001' }], ['network', { network: 'eip155:1' }], ['asset', { asset: '0x' + '2'.repeat(40) }], ['scheme', { scheme: 'upto' }], ['zero', { amount: '0' }]]) {
  let threw = false; try { L.pickRequirement({ accepts: [{ ...goodReq, ...bad }] }); } catch (e) { threw = e.code === 'payment_refused'; }
  t('pick refuses ' + n, threw);
}
for (let i = 0; i < 10; i++) {
  const pk = generatePrivateKey(); const acct = privateKeyToAccount(pk);
  const d = { name: 'USD Coin', version: '2', chainId: 8453, verifyingContract: L.BASE_USDC };
  const m = { from: acct.address, to: L.DEVX_PAY_TO, value: '10000', validAfter: String(i), validBefore: '99999999999', nonce: '0x' + String(i).padStart(2, '0').repeat(32) };
  const v = await acct.signTypedData({ domain: d, types: TYPES, primaryType: 'TransferWithAuthorization', message: m });
  t('sig == viem #' + i, v === L.signTransferWithAuthorization(pk, d, m) && acct.address === L.addressFromKey(pk));
}

// ---- mock server
const mock = { freeMode: 'ok', accepts: goodReq, seenPayments: [], settleOk: true };
const pr = () => ({ x402Version: 2, error: 'Payment required', resource: { url: 'http://mock/v1/token/verdict', description: 'x', mimeType: 'application/json' }, accepts: [mock.accepts], extensions: { bazaar: { info: { input: { type: 'http' } } } } });
const result = (tier) => ({ tier, verdict: 'danger', risk_score: 91, confidence: 0.9, chain: 'base', token: { address: TOKEN, symbol: 'BAD', name: 'Bad' }, flags: { honeypot: true, mintable: false }, reasons: [{ severity: 'high', code: 'sell_fail', message: 'Sell reverted' }], reasons_total: 4, honeypot: { performed: true, buy_ok: true, sell_ok: false }, liquidity: { total_usd: 1234.5 }, withheld: ['holders'] });
const srv = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  const send = (s, b, h = {}) => { res.writeHead(s, { 'content-type': 'application/json', ...h }); res.end(JSON.stringify(b)); };
  if (u.pathname === '/v1/token/free') {
    if (mock.freeMode === 'exhausted') return send(402, { error: 'free_quota_exhausted' }, { 'PAYMENT-REQUIRED': Buffer.from(JSON.stringify(pr())).toString('base64'), 'x-free-limit': '10', 'x-free-remaining': '0', 'x-free-reset': '2026-10-24T00:00:00.000Z' });
    if (mock.freeMode === 'error') return send(400, { error: 'invalid_address' });
    return send(200, { operation_id: 'op1', result: result('free_teaser') }, { 'x-free-limit': '10', 'x-free-remaining': '7', 'x-free-reset': '2026-10-24T00:00:00.000Z' });
  }
  if (u.pathname === '/v1/token/verdict') {
    const sig = req.headers['payment-signature'];
    if (!sig) return send(402, { x402Version: 1, error: 'pay' }, { 'PAYMENT-REQUIRED': Buffer.from(JSON.stringify(pr())).toString('base64') });
    const p = JSON.parse(Buffer.from(sig, 'base64').toString());
    mock.seenPayments.push(p);
    const a = p.payload.authorization;
    const valid = await verifyTypedData({ address: a.from, domain: { name: 'USD Coin', version: '2', chainId: 8453, verifyingContract: L.BASE_USDC }, types: TYPES, primaryType: 'TransferWithAuthorization', message: a, signature: p.payload.signature });
    if (!valid || !mock.settleOk) return send(402, { error: 'payment_failed', message: valid ? 'insufficient_funds' : 'bad signature' });
    return send(200, { operation_id: 'op2', result: result('full') }, { 'PAYMENT-RESPONSE': Buffer.from(JSON.stringify({ success: true, transaction: '0xabc', network: L.BASE_NETWORK, payer: a.from })).toString('base64') });
  }
  send(404, {});
});
await new Promise((r) => srv.listen(0, r));
const BASE = `http://127.0.0.1:${srv.address().port}`;
const run = (args, env = {}) => new Promise((resolve) => {
  const e = { ...process.env, ...env }; for (const k of L.KEY_ENV_VARS) if (!(k in env)) delete e[k];
  const p = spawn(process.execPath, [BIN, ...args], { env: e }); let out = '', err = '';
  p.stdout.on('data', (d) => (out += d)); p.stderr.on('data', (d) => (err += d)); p.on('close', (code) => resolve({ code, out, err }));
});
const PK = generatePrivateKey(); const ADDR = privateKeyToAccount(PK).address;
const noKeyLeak = (r) => !r.out.includes(PK.slice(2)) && !r.err.includes(PK.slice(2));

let r = await run(['--help']); t('help', r.code === 0 && r.out.includes('Usage: npx devx-tokencheck'));
r = await run(['--version']); t('version', r.code === 0 && r.out.trim() === L.VERSION);
r = await run(['0x123', '--base-url', BASE]); t('invalid addr exit 3', r.code === 3 && /not a valid/.test(r.err));
r = await run([TOKEN, '--chain', 'doge', '--base-url', BASE]); t('bad chain', r.code === 3);
r = await run([TOKEN, '--base-url', BASE]); t('free human', r.code === 2 && r.out.includes('DANGER') && r.out.includes('Quota: 7/10') && r.out.includes('Sell reverted') && r.out.includes('3 more reasons'), r);
r = await run([TOKEN, '--json', '--base-url', BASE]); { const j = JSON.parse(r.out); t('free json', j.ok && j.cli.source === 'free' && j.cli.quota.remaining === 7 && j.result.verdict === 'danger'); }
mock.seenPayments = [];
r = await run([TOKEN, '--base-url', BASE], { DEVX_PRIVATE_KEY: PK }); t('free with key does not pay', r.code === 2 && mock.seenPayments.length === 0);
mock.freeMode = 'exhausted';
r = await run([TOKEN, '--json', '--base-url', BASE]); { const j = JSON.parse(r.out); t('exhausted no key exit 4', r.code === 4 && j.error === 'free_quota_exhausted' && mock.seenPayments.length === 0); }
r = await run([TOKEN, '--no-pay', '--base-url', BASE], { DEVX_PRIVATE_KEY: PK }); t('--no-pay with key does not pay', r.code === 4 && mock.seenPayments.length === 0);
r = await run([TOKEN, '--json', '--base-url', BASE], { EVM_PRIVATE_KEY: PK }); { const j = JSON.parse(r.out); t('exhausted auto-pays', r.code === 2 && j.cli.source === 'paid' && j.cli.payment.transaction === '0xabc' && mock.seenPayments.length === 1, r); t('no key leak', noKeyLeak(r)); }
const sp = mock.seenPayments[0];
t('payload v2 shape', sp.x402Version === 2 && sp.accepted.payTo === L.DEVX_PAY_TO && sp.payload.authorization.from === ADDR && sp.payload.authorization.value === '10000' && sp.extensions?.bazaar && sp.resource?.url);
t('validBefore short', Number(sp.payload.authorization.validBefore) - Date.now() / 1000 <= 301);
mock.freeMode = 'ok';
r = await run([TOKEN, '--pay', '--base-url', BASE], { DEVX_PRIVATE_KEY: PK }); t('--pay human', r.code === 2 && r.out.includes('Paid $0.01 USDC on Base, tx 0xabc') && mock.seenPayments.length === 2 && noKeyLeak(r));
r = await run([TOKEN, '--pay', '--base-url', BASE]); t('--pay without key', r.code === 3 && /needs a wallet key/.test(r.err));
r = await run([TOKEN, '--pay', '--no-pay', '--base-url', BASE], { DEVX_PRIVATE_KEY: PK }); t('--pay --no-pay', r.code === 3);
r = await run([TOKEN, '--pay', '--base-url', BASE], { DEVX_PRIVATE_KEY: 'nothex' }); t('bad key msg, no echo', r.code === 3 && /not a 32-byte hex/.test(r.err) && !r.err.includes('nothex'));
mock.accepts = { ...goodReq, payTo: '0x' + '9'.repeat(40) };
r = await run([TOKEN, '--pay', '--json', '--base-url', BASE], { DEVX_PRIVATE_KEY: PK }); t('refuses wrong payee', r.code === 3 && JSON.parse(r.out).error === 'payment_refused' && mock.seenPayments.length === 2);
mock.accepts = { ...goodReq, amount: '20000' };
r = await run([TOKEN, '--pay', '--base-url', BASE], { DEVX_PRIVATE_KEY: PK }); t('refuses > $0.01', r.code === 3 && mock.seenPayments.length === 2);
mock.accepts = goodReq; mock.settleOk = false;
r = await run([TOKEN, '--pay', '--json', '--base-url', BASE], { DEVX_PRIVATE_KEY: PK }); t('payment failure surfaced', r.code === 3 && JSON.parse(r.out).error === 'payment_failed');
mock.settleOk = true; mock.freeMode = 'error';
r = await run([TOKEN, '--base-url', BASE]); t('http error', r.code === 3);
srv.close();

// ---- live (production): 2 free checks + 1 unfunded paid attempt (rejected, nothing charged)
if (LIVE) {
  r = await run([TOKEN, '--json']);
  let j = null; try { j = JSON.parse(r.out); } catch { /* */ }
  t('live free json', j && ((j.ok && j.cli.source === 'free' && j.result?.tier === 'free_teaser' && ['safe', 'caution', 'danger'].includes(j.result.verdict)) || j.error === 'free_quota_exhausted'), r.out.slice(0, 300));
  r = await run(['DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263', '--chain', 'sol']);
  t('live free human solana', [0, 1, 2, 4].includes(r.code) && (r.out.includes('DevX Token Check') || r.err.includes('free quota')), r.out.slice(0, 300) + r.err);
  const unfunded = generatePrivateKey();
  r = await run([TOKEN, '--pay', '--json'], { DEVX_PRIVATE_KEY: unfunded });
  try { j = JSON.parse(r.out); } catch { j = null; }
  t('live unfunded pay rejected', r.code === 3 && j && j.error === 'payment_failed', r.out.slice(0, 400));
  t('live unfunded no key leak', !r.out.includes(unfunded.slice(2)) && !r.err.includes(unfunded.slice(2)));
}
console.log(`${pass}/${pass + failn} passed`);
process.exit(failn ? 1 : 0);
