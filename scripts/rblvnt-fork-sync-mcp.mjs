#!/usr/bin/env node
/**
 * Restricted local stdio MCP server for SteveSync (#524).
 *
 * Uses Steve's existing public_repo GITHUB_PAT (zero permission expansion, zero
 * new secrets, zero npm dependencies — OS Node 24 built-ins only).
 *
 * Exposes strictly three scoped tools for geministeve/rblvnt <-> rebelventures/rblvnt:
 *   1. sync_fork_branch       (branch-only preview, or exact SHA pair fast-forward; no force push)
 *   2. update_pr_branch       (prNumber-only preview, or exact expectedHeadSha 2-parent merge update)
 *   3. verify_pr_branch_update (strictly read-only bounded resume after an accepted update)
 *
 * Never exposes PR merge, force push, arbitrary repo writes, workflow edits, or admin actions.
 * Treats redacted GitHub ruleset `bypass_actors` honestly (`releaseProtectionVerified: false`,
 * `requiresMaintainerProtectionCheck: true`) and fails closed on missing GITHUB_PAT before
 * making any GitHub API call.
 */
import readline from 'node:readline'
import { pathToFileURL } from 'node:url'
import {
  previewForkBranchSync,
  syncForkBranchFastForward,
  previewStalePullRequestBranch,
  updateStalePullRequestBranch,
  verifyUpdatedPullRequestBranch,
  redactToken,
} from './github-branch-sync.mjs'

const SERVER_INFO = Object.freeze({
  name: 'rblvnt-fork-sync',
  version: '2.0.0',
})

const PROTOCOL_VERSION = '2024-11-05'
const SHA40_PATTERN = '^[0-9a-f]{40}$'

export const STEVESYNC_MCP_TOOLS = Object.freeze([
  {
    name: 'sync_fork_branch',
    description: 'Preview with branch only. Supply both exact SHA values from preview to fast-forward geministeve/rblvnt only (no force push, zero divergence). Recheck after any failure.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['branch'],
      properties: {
        branch: { type: 'string', enum: ['main', 'rblvnt.agents'] },
        expectedForkSha: { type: 'string', pattern: SHA40_PATTERN },
        expectedUpstreamSha: { type: 'string', pattern: SHA40_PATTERN },
      },
    },
  },
  {
    name: 'update_pr_branch',
    description: 'Preview with prNumber only. Supply exact expectedHeadSha from preview to merge upstream base into Steve\'s own open PR on geministeve/rblvnt (strict mergeable===true, at most one non-force PUT, bounded read-only verification). Never merges PRs or assumes redacted bypass_actors are zero.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['prNumber'],
      properties: {
        prNumber: { type: 'integer', minimum: 1 },
        expectedHeadSha: { type: 'string', pattern: SHA40_PATTERN },
        expectedBaseSha: { type: 'string', pattern: SHA40_PATTERN },
        previousHeadSha: { type: 'string', pattern: SHA40_PATTERN },
        expectedFiles: {
          type: 'array',
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['filename', 'sha', 'status'],
            properties: {
              filename: { type: 'string', minLength: 1 },
              sha: { type: 'string', minLength: 1 },
              status: { type: 'string', minLength: 1 },
            },
          },
        },
        maxHeadPolls: { type: 'integer', minimum: 1, maximum: 10 },
        maxCiPolls: { type: 'integer', minimum: 1, maximum: 10 },
        pollIntervalMs: { type: 'integer', minimum: 0, maximum: 10000 },
      },
    },
  },
  {
    name: 'verify_pr_branch_update',
    description: 'Strictly read-only resumable verification after one accepted update_pr_branch write. Checks delayed head, 2-parent merge commit, reviewed-file blob parity, ruleset visibility, fresh CI (pending vs failed), and independent exact-head approval. Zero writes.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['prNumber', 'baseBranch', 'previousHeadSha', 'expectedBaseSha', 'preFiles'],
      properties: {
        prNumber: { type: 'integer', minimum: 1 },
        baseBranch: { type: 'string', enum: ['main', 'rblvnt.agents'] },
        previousHeadSha: { type: 'string', pattern: SHA40_PATTERN },
        expectedBaseSha: { type: 'string', pattern: SHA40_PATTERN },
        preFiles: {
          type: 'array',
          minItems: 1,
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['filename', 'sha', 'status'],
            properties: {
              filename: { type: 'string', minLength: 1 },
              sha: { type: 'string', minLength: 1 },
              status: { type: 'string', minLength: 1 },
            },
          },
        },
        maxHeadPolls: { type: 'integer', minimum: 1, maximum: 10 },
        maxCiPolls: { type: 'integer', minimum: 1, maximum: 10 },
        pollIntervalMs: { type: 'integer', minimum: 0, maximum: 10000 },
      },
    },
  },
])

function readPat(env = process.env) {
  const token = String(env.GITHUB_PAT || '').trim()
  return token.length > 0 ? token : null
}

function readApiBase(env = process.env) {
  const raw = String(env.GITHUB_API_BASE || 'https://api.github.com').trim()
  return raw.length > 0 ? raw : 'https://api.github.com'
}

export async function dispatchMcpToolCall(name, args = {}, { env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const token = readPat(env)
  if (!token) {
    return {
      isError: true,
      payload: { error: 'missing_credential' },
    }
  }
  const apiBase = readApiBase(env)
  const input = args && typeof args === 'object' && !Array.isArray(args) ? args : {}

  try {
    if (name === 'sync_fork_branch') {
      const hasForkSha = input.expectedForkSha !== undefined && input.expectedForkSha !== ''
      const hasUpstreamSha = input.expectedUpstreamSha !== undefined && input.expectedUpstreamSha !== ''
      if (hasForkSha !== hasUpstreamSha) {
        return {
          isError: true,
          payload: {
            error: 'INVALID_ARGS',
            message: 'Supply neither SHA for read-only preview, or both expectedForkSha and expectedUpstreamSha to fast-forward',
          },
        }
      }
      if (!hasForkSha && !hasUpstreamSha) {
        const res = await previewForkBranchSync({ branch: input.branch, token, apiBase, fetchImpl })
        return { isError: false, payload: res }
      }
      const res = await syncForkBranchFastForward({
        branch: input.branch,
        expectedForkSha: input.expectedForkSha,
        expectedUpstreamSha: input.expectedUpstreamSha,
        token,
        apiBase,
        fetchImpl,
      })
      return { isError: false, payload: res }
    }

    if (name === 'update_pr_branch') {
      const hasHeadSha = input.expectedHeadSha !== undefined && input.expectedHeadSha !== ''
      if (!hasHeadSha) {
        const res = await previewStalePullRequestBranch({
          prNumber: input.prNumber,
          token,
          apiBase,
          fetchImpl,
        })
        return { isError: false, payload: res }
      }
      const res = await updateStalePullRequestBranch({
        prNumber: input.prNumber,
        expectedHeadSha: input.expectedHeadSha,
        expectedBaseSha: input.expectedBaseSha ?? null,
        previousHeadSha: input.previousHeadSha ?? null,
        expectedFiles: input.expectedFiles ?? null,
        maxHeadPolls: input.maxHeadPolls,
        maxCiPolls: input.maxCiPolls,
        pollIntervalMs: input.pollIntervalMs,
        token,
        apiBase,
        fetchImpl,
      })
      return { isError: false, payload: res }
    }

    if (name === 'verify_pr_branch_update') {
      const res = await verifyUpdatedPullRequestBranch({
        prNumber: input.prNumber,
        baseBranch: input.baseBranch,
        previousHeadSha: input.previousHeadSha,
        expectedBaseSha: input.expectedBaseSha,
        preFiles: input.preFiles,
        maxHeadPolls: input.maxHeadPolls,
        maxCiPolls: input.maxCiPolls,
        pollIntervalMs: input.pollIntervalMs,
        token,
        apiBase,
        fetchImpl,
      })
      return { isError: false, payload: res }
    }

    return {
      isError: true,
      payload: { error: 'UNKNOWN_TOOL', message: `Tool not allowed: ${String(name)}` },
    }
  } catch (err) {
    return {
      isError: true,
      payload: {
        error: err?.code || 'TOOL_ERROR',
        message: redactToken(err?.message || String(err), token),
      },
    }
  }
}

export async function handleJsonRpcMessage(msg, deps = {}) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: msg?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
    }
  }

  // Notifications have no id and require no response
  if (msg.id === undefined) return null

  const { id, method, params } = msg
  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    }
  }
  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} }
  }
  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: STEVESYNC_MCP_TOOLS },
    }
  }
  if (method === 'tools/call') {
    const toolName = params?.name
    const toolArgs = params?.arguments || {}
    const outcome = await dispatchMcpToolCall(toolName, toolArgs, deps)
    return {
      jsonrpc: '2.0',
      id,
      result: {
        isError: outcome.isError,
        content: [{ type: 'text', text: JSON.stringify(outcome.payload) }],
      },
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${String(method)}` },
  }
}

export function startStdioMcpServer({
  input = process.stdin,
  output = process.stdout,
  env = process.env,
  fetchImpl = globalThis.fetch,
} = {}) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity })
  let pending = Promise.resolve()

  rl.on('line', line => {
    const trimmed = line.trim()
    if (!trimmed) return
    pending = pending.then(async () => {
      let msg
      try {
        msg = JSON.parse(trimmed)
      } catch {
        output.write(JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' },
        }) + '\n')
        return
      }
      const reply = await handleJsonRpcMessage(msg, { env, fetchImpl })
      if (reply !== null) {
        output.write(JSON.stringify(reply) + '\n')
      }
    })
  })

  return new Promise(resolve => {
    rl.once('close', () => {
      pending.finally(() => resolve())
    })
  })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startStdioMcpServer().then(() => process.exit(0))
}
