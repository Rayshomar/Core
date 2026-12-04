#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Foundry signs operations; Node retains rejected JSON-RPC responses as evidence.
import { spawnSync } from 'node:child_process';
import { mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = dirname(fileURLToPath(import.meta.url));
const caseId = process.env.CASE_ID;
const chainRpc = process.env.CHAIN_RPC_URL;
const bundlerRpc = process.env.BUNDLER_RPC_URL;
if (!caseId || !/^[A-Za-z0-9-]+$/.test(caseId) || !chainRpc || !bundlerRpc) {
  throw new Error('Set CASE_ID, CHAIN_RPC_URL and BUNDLER_RPC_URL');
}
const queue = join(root, 'results', 'queued');
const results = process.env.RESULTS_DIR ?? join(root, 'results', 'local');
await mkdir(queue, { recursive: true });
await mkdir(results, { recursive: true });
for (const file of await readdir(queue)) {
  if (file.startsWith(`${caseId}-`) && file.endsWith('.json')) await rm(join(queue, file));
}

const forge = spawnSync(process.env.FORGE_BIN ?? 'forge',
  ['script', 'script/Run.s.sol:Run', '--rpc-url', chainRpc, '--silent'],
  { cwd: root, env: process.env, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
if (forge.error) throw forge.error;
if (forge.status !== 0) throw new Error(`Forge preparation failed:\n${forge.stderr}\n${forge.stdout}`);

async function rpc(url, method, params) {
  try {
    const res = await fetch(url, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(30_000),
    });
    const raw = await res.text();
    let body;
    try { body = JSON.parse(raw); } catch { body = { error: { message: raw } }; }
    return { httpStatus: res.status, body };
  } catch (error) {
    return { httpStatus: null, body: { error: { message: String(error) } } };
  }
}

async function receipt(hash) {
  for (let attempt = 0; attempt < 10; attempt++) {
    const response = await rpc(bundlerRpc, 'eth_getUserOperationReceipt', [hash]);
    if (response.body?.result || response.body?.error) return response;
    await new Promise(resolve => setTimeout(resolve, 2_000));
  }
  return { httpStatus: null, body: { result: null, pending: true } };
}

const files = (await readdir(queue)).filter(f => f.startsWith(`${caseId}-`) && f.endsWith('.json'));
if (!files.length) throw new Error(`Foundry produced no requests for ${caseId}`);
const supportedEntryPoints = caseId === 'C3-precompile'
  ? null : await rpc(bundlerRpc, 'eth_supportedEntryPoints', []);
const cases = await Promise.all(files.map(async file => ({
  file, prepared: JSON.parse(await readFile(join(queue, file), 'utf8')),
})));
// Submit all C1 operations together, then poll receipts together.
const sent = await Promise.all(cases.map(async ({ file, prepared }) => {
  const params = JSON.parse(prepared.params);
  const endpoint = prepared.method === 'eth_call' ? chainRpc : bundlerRpc;
  return { file, prepared, params, response: await rpc(endpoint, prepared.method, params) };
}));
const outcomes = await Promise.all(sent.map(async ({ file, prepared, params, response }) => {
  const hash = response.body?.result;
  const userOpReceipt = prepared.method === 'eth_sendUserOperation' && typeof hash === 'string'
    ? await receipt(hash) : null;
  const txHash = userOpReceipt?.body?.result?.receipt?.transactionHash
    ?? userOpReceipt?.body?.result?.transactionHash;
  const transactionReceipt = txHash ? await rpc(chainRpc, 'eth_getTransactionReceipt', [txHash]) : null;
  const gas = userOpReceipt?.body?.result;
  const result = {
    case: prepared.case, index: prepared.index, method: prepared.method,
    request: { method: prepared.method, params }, bundlerResponse: response,
    supportedEntryPoints, userOpReceipt, transactionReceipt,
    actualGasCost: gas?.actualGasCost ?? null,
    actualGasUsed: gas?.actualGasUsed ?? null,
    l1DataFee: transactionReceipt?.body?.result?.l1Fee ?? null,
    precompilePresent: prepared.method === 'eth_call'
      ? response.body?.result === `0x${'0'.repeat(63)}1` : null,
  };
  await writeFile(join(results, file), `${JSON.stringify(result, null, 2)}\n`);
  return Boolean(hash && prepared.method === 'eth_sendUserOperation');
}));
const accepted = outcomes.filter(Boolean).length;
const summary = sent[0]?.prepared.method === 'eth_call'
  ? `${caseId}: RPC probe recorded`
  : `${caseId}: ${accepted}/${sent.length} UserOps accepted`;
process.stdout.write(`${summary}; results in ${results}\n`);
