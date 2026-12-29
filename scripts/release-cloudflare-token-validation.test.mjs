import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { generateKeyPairSync } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import {
  ScopedCredentialBroker,
  ALLOWED_CF_PERMISSION_GROUPS,
  REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME,
  FORBIDDEN_CF_LEGACY_PERMISSION_GROUP_IDS,
  VERIFIED_CF_WORKER_RESOURCE_SCOPES,
  validatePinnedCloudflareWorkerSchema,
  validateVerifiedCloudflarePermissionGroup,
  validateCanonicalCloudflareWorkerMetadata,
  isStrictEmptyCloudflareZonesResponse,
  assertCloudflarePolicyBinding,
} from './release-credentials.mjs'
import { computeTrustedCodeManifest } from './release-runner.mjs'
import { startReleaseRunnerCli } from './release-runner-cli.mjs'

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url))
const CODE_ROOT = path.resolve(SCRIPTS_DIR, '..')

const ACCOUNT_ID = 'acct-fixture-562-001'
const OTHER_ACCOUNT_ID = 'acct-other-562-999'
const TOKEN_ID = 'cf-tok-562-001'
const DEPLOY_TOKEN = 'cfat_fixture_deploy_token_562_0123456789abcdef'
const VERIFIER_TOKEN = 'cfat_fixture_verifier_token_562_fedcba9876543210'
const PINNED_EDITOR_GROUP_ID = 'a1b2c3d4e5f60718293a4b5c6d7e8f90'
const PINNED_WORKER_RESOURCE_KEY = 'com.cloudflare.edge.worker.script.rblvnt-agents'
const LEGACY_WORKERS_SCRIPTS_WRITE_ID = 'e086da7e2179491d91ee5f35b3ca210a'
const LEGACY_WORKERS_SCRIPTS_READ_ID = '1a71c399035b4950a1bd1466bbe4f420'
const NOW_ISO = '2026-12-28T21:00:00.000Z'
const EXPIRES_24H_ISO = '2026-12-29T21:00:00.000Z'

const { privateKey: TEST_GH_PEM } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
})
const { privateKey: TEST_GH_READER_PEM } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
})

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rblvnt-562-'))
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => fs.rmSync(dir, { recursive: true, force: true }))
}

function makeJsonRes(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async text() {
      return typeof body === 'string' ? body : JSON.stringify(body)
    },
  }
}

function makePolicy(overrides = {}) {
  return {
    repo: 'rebelventures/rblvnt',
    workerName: 'rblvnt-agents',
    githubOwner: 'rebelventures',
    githubAppId: '6434820',
    githubInstallationId: '198588985',
    cloudflareAccountId: ACCOUNT_ID,
    cloudflareTokenId: TOKEN_ID,
    cloudflareWorkerEditorPermissionGroupId: PINNED_EDITOR_GROUP_ID,
    cloudflareWorkerResourceKey: PINNED_WORKER_RESOURCE_KEY,
    allowedCfPermissionGroups: [...ALLOWED_CF_PERMISSION_GROUPS],
    ...overrides,
  }
}

function makeValidPolicyDetail(overrides = {}) {
  return {
    success: true,
    result: {
      id: TOKEN_ID,
      status: 'active',
      expires_on: EXPIRES_24H_ISO,
      policies: [
        {
          effect: 'allow',
          resources: {
            [`com.cloudflare.api.account.${ACCOUNT_ID}`]: {
              [PINNED_WORKER_RESOURCE_KEY]: '*',
            },
          },
          permission_groups: [
            {
              id: PINNED_EDITOR_GROUP_ID,
              name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME,
            },
          ],
        },
      ],
      ...overrides,
    },
  }
}

function makeVerifiedPermissionGroup(overrides = {}) {
  return {
    id: PINNED_EDITOR_GROUP_ID,
    name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME,
    scopes: [VERIFIED_CF_WORKER_RESOURCE_SCOPES[0]],
    is_selectable: true,
    ...overrides,
  }
}

function createMockCfFetch(opts = {}) {
  const calls = []
  const {
    accountVerifyStatus = 200,
    accountVerifyBody = {
      success: true,
      result: { id: TOKEN_ID, status: 'active', expires_on: EXPIRES_24H_ISO },
    },
    userVerifyStatus = 401,
    userVerifyBody = {
      success: false,
      errors: [{ code: 1000, message: 'User verify does not validate account-owned tokens' }],
    },
    permissionGroupsStatus = 200,
    permissionGroupsBody = {
      success: true,
      result: [makeVerifiedPermissionGroup()],
    },
    policyStatus = 200,
    policyDetail = makeValidPolicyDetail(),
    probeStatuses = {},
    probeBodies = {},
    settingsStatus = 200,
    verifierSettingsStatus = null,
    verifierSettingsBody = null,
    workerMetaStatus = 404,
    workerMetaBody = { success: false, errors: [{ message: 'Canonical Worker metadata not mocked' }] },
    verifierWorkerMetaStatus = null,
    verifierWorkerMetaBody = null,
    deployWorkerMetaStatus = null,
    deployWorkerMetaBody = null,
    settingsBody = {
      success: true,
      result: {
        logpush: false,
        bindings: [
          { type: 'd1', name: 'OBS' },
          { type: 'ai', name: 'AI' },
          { type: 'plain_text', name: 'AI_BRIEF_ENABLED', text: 'false' },
        ],
      },
    },
  } = opts

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url)
    const pathname = u.pathname
    const auth = init.headers?.Authorization || ''
    calls.push({ method: init.method || 'GET', pathname, auth })

    if (pathname === '/client/v4/user/tokens/verify') {
      return makeJsonRes(userVerifyStatus, userVerifyBody)
    }
    if (pathname === `/client/v4/accounts/${ACCOUNT_ID}/tokens/verify`) {
      if (auth !== `Bearer ${DEPLOY_TOKEN}`) return makeJsonRes(401, { success: false })
      return makeJsonRes(accountVerifyStatus, accountVerifyBody)
    }
    if (pathname === `/client/v4/accounts/${ACCOUNT_ID}/tokens/permission_groups`) {
      if (auth !== `Bearer ${VERIFIER_TOKEN}`) {
        return makeJsonRes(403, { success: false, errors: [{ message: 'Separate read-only verifier token required' }] })
      }
      return makeJsonRes(permissionGroupsStatus, permissionGroupsBody)
    }
    if (pathname === `/client/v4/accounts/${ACCOUNT_ID}/tokens/${TOKEN_ID}`) {
      if (auth !== `Bearer ${VERIFIER_TOKEN}`) {
        return makeJsonRes(403, { success: false, errors: [{ message: 'Separate read-only verifier token required' }] })
      }
      return makeJsonRes(policyStatus, policyDetail)
    }
    const probeMap = {
      [`/client/v4/accounts/${ACCOUNT_ID}/billing/profile`]: 'billing',
      '/client/v4/zones': 'dns_zones',
      [`/client/v4/accounts/${ACCOUNT_ID}/d1/database`]: 'd1_admin',
      [`/client/v4/accounts/${ACCOUNT_ID}/tokens`]: 'account_tokens',
      [`/client/v4/accounts/${ACCOUNT_ID}/r2/buckets`]: 'r2_buckets',
      [`/client/v4/accounts/${ACCOUNT_ID}/storage/kv/namespaces`]: 'kv_namespaces',
      [`/client/v4/accounts/${ACCOUNT_ID}/queues`]: 'queues',
    }
    if (probeMap[pathname]) {
      const cap = probeMap[pathname]
      const status = probeStatuses[cap] ?? 403
      const body = Object.hasOwn(probeBodies, cap) ? probeBodies[cap] : { success: status === 200 }
      return makeJsonRes(status, body)
    }
    if (pathname === `/client/v4/accounts/${ACCOUNT_ID}/workers/workers/rblvnt-agents`) {
      if (auth === `Bearer ${VERIFIER_TOKEN}`) {
        return makeJsonRes(verifierWorkerMetaStatus ?? workerMetaStatus, verifierWorkerMetaBody ?? workerMetaBody)
      }
      if (auth === `Bearer ${DEPLOY_TOKEN}`) {
        return makeJsonRes(deployWorkerMetaStatus ?? workerMetaStatus, deployWorkerMetaBody ?? workerMetaBody)
      }
      return makeJsonRes(401, { success: false })
    }
    if (pathname === `/client/v4/accounts/${ACCOUNT_ID}/workers/scripts/rblvnt-agents/settings`) {
      if (auth === `Bearer ${VERIFIER_TOKEN}` && (verifierSettingsStatus !== null || verifierSettingsBody !== null)) {
        return makeJsonRes(verifierSettingsStatus ?? 200, verifierSettingsBody ?? settingsBody)
      }
      return makeJsonRes(settingsStatus, settingsBody)
    }
    return makeJsonRes(404, { success: false, error: `Unmocked ${pathname}` })
  }

  return { fetchImpl, calls }
}

function createBroker({ fetchImpl, credentialPolicy = makePolicy(), deployToken = DEPLOY_TOKEN, verifierToken = VERIFIER_TOKEN } = {}) {
  return new ScopedCredentialBroker({
    cloudflareApiToken: deployToken,
    cloudflarePolicyVerifierToken: verifierToken,
    cloudflareAccountId: ACCOUNT_ID,
    cloudflareApiBase: 'https://api.cloudflare.com/client/v4',
    credentialPolicy,
    fetchImpl,
    now: () => NOW_ISO,
  })
}

test('#562 Defect 1: uses /accounts/{accountId}/tokens/verify exclusively and NEVER falls back to /user/tokens/verify', async () => {
  // 1. Account-owned token: /accounts/{id}/tokens/verify=200 while /user/tokens/verify=401 -> succeeds in 11 GETs, 0 user-verify calls
  {
    const { fetchImpl, calls } = createMockCfFetch({
      accountVerifyStatus: 200,
      userVerifyStatus: 401,
    })
    const broker = createBroker({ fetchImpl })
    const acquired = await broker.acquireCloudflareDeployToken({
      workerName: 'rblvnt-agents',
      scope: 'worker_deploy_only',
    })
    assert.equal(acquired.policyVerified, true)
    assert.equal(acquired.tokenId, TOKEN_ID)
    assert.equal(acquired.accountId, ACCOUNT_ID)
    assert.equal(acquired.expiresOn, EXPIRES_24H_ISO)
    assert.equal(acquired.verifiedDeniedCapabilities.length, 7)
    assert.deepEqual(acquired.verifiedNoVisibleResources, [])
    assert.equal(acquired.capabilityProbeOutcomes.dns_zones.outcome, 'denied')
    assert.equal(acquired.capabilityProbeOutcomes.dns_zones.httpStatus, 403)
    assert.equal(calls.length, 11, 'Expected exactly 11 GETs: account verify + permission_groups + policy lookup + 7 negative probes + /settings')
    assert.equal(calls[0].pathname, `/client/v4/accounts/${ACCOUNT_ID}/tokens/verify`)
    assert.equal(calls[1].pathname, `/client/v4/accounts/${ACCOUNT_ID}/tokens/permission_groups`)
    assert.equal(calls[2].pathname, `/client/v4/accounts/${ACCOUNT_ID}/tokens/${TOKEN_ID}`)
    assert.equal(calls.filter(c => c.pathname === '/client/v4/user/tokens/verify').length, 0)
  }

  // 2. User-owned token control: /accounts/{id}/tokens/verify=401 while /user/tokens/verify would return 200 -> fails closed in 1 GET, zero fallback
  {
    const { fetchImpl, calls } = createMockCfFetch({
      accountVerifyStatus: 401,
      accountVerifyBody: { success: false, errors: [{ code: 1000, message: 'Invalid account token' }] },
      userVerifyStatus: 200,
      userVerifyBody: { success: true, result: { id: TOKEN_ID, status: 'active', expires_on: EXPIRES_24H_ISO } },
    })
    const broker = createBroker({ fetchImpl })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'CREDENTIAL_VERIFY_FAILED'
    )
    assert.equal(calls.length, 1, 'Must stop immediately after 1 failed account verify call')
    assert.equal(calls[0].pathname, `/client/v4/accounts/${ACCOUNT_ID}/tokens/verify`)
    assert.equal(calls.filter(c => c.pathname === '/client/v4/user/tokens/verify').length, 0, 'Must NEVER fall back to /user/tokens/verify')
  }
})

test('#562 Defect 2: rejects account-wide/product-wide, legacy broad, extra-worker, wrong-account, multi-policy, and unrecognized scopes fail-closed', async () => {
  const negativeCases = [
    {
      label: 'exact #562 repro: account-wide resource on correct account + legacy Workers Scripts Write',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { [`com.cloudflare.api.account.${ACCOUNT_ID}`]: '*' },
          permission_groups: [{ id: LEGACY_WORKERS_SCRIPTS_WRITE_ID, name: 'Workers Scripts Write' }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'account-wide resource on correct account even with pinned Editor permission group',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { [`com.cloudflare.api.account.${ACCOUNT_ID}`]: '*' },
          permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'wildcard all-accounts scope',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { 'com.cloudflare.api.account.*': '*' },
          permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'product-wide wildcard Worker resource under correct account',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: {
            [`com.cloudflare.api.account.${ACCOUNT_ID}`]: {
              'com.cloudflare.edge.worker.script.*': '*',
            },
          },
          permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'extra Worker alongside rblvnt-agents in same policy',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: {
            [`com.cloudflare.api.account.${ACCOUNT_ID}`]: {
              [PINNED_WORKER_RESOURCE_KEY]: '*',
              'com.cloudflare.edge.worker.script.extra-worker': '*',
            },
          },
          permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'second policy adding extra Worker or read access',
      policyDetail: makeValidPolicyDetail({
        policies: [
          {
            effect: 'allow',
            resources: { [`com.cloudflare.api.account.${ACCOUNT_ID}`]: { [PINNED_WORKER_RESOURCE_KEY]: '*' } },
            permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
          },
          {
            effect: 'allow',
            resources: { [`com.cloudflare.api.account.${ACCOUNT_ID}`]: { 'com.cloudflare.edge.worker.script.second-worker': '*' } },
            permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
          },
        ],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'wrong account ID wrapping target worker',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: {
            [`com.cloudflare.api.account.${OTHER_ACCOUNT_ID}`]: {
              [PINNED_WORKER_RESOURCE_KEY]: '*',
            },
          },
          permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'unrecognized resource key even on correct account',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: {
            [`com.cloudflare.api.account.${ACCOUNT_ID}`]: {
              'com.cloudflare.unknown.product.rblvnt-agents': '*',
            },
          },
          permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'Workers for Platforms dispatch namespace scope (grants create/delete across namespace)',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: {
            [`com.cloudflare.api.account.${ACCOUNT_ID}`]: {
              'com.cloudflare.edge.worker.namespace.0123456789abcdef0123456789abcdef': '*',
            },
          },
          permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'flat top-level worker key omitting accountId binding',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { [PINNED_WORKER_RESOURCE_KEY]: '*' },
          permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'legacy Workers Scripts Write on individual worker resource',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { [`com.cloudflare.api.account.${ACCOUNT_ID}`]: { [PINNED_WORKER_RESOURCE_KEY]: '*' } },
          permission_groups: [{ id: LEGACY_WORKERS_SCRIPTS_WRITE_ID, name: 'Workers Scripts Write' }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'product-wide Workers Editor role name',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { [`com.cloudflare.api.account.${ACCOUNT_ID}`]: { [PINNED_WORKER_RESOURCE_KEY]: '*' } },
          permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: 'Workers Editor' }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'Individual Workers Admin (includes delete)',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { [`com.cloudflare.api.account.${ACCOUNT_ID}`]: { [PINNED_WORKER_RESOURCE_KEY]: '*' } },
          permission_groups: [{ id: '99887766554433221100ffeeddccbbaa', name: 'Individual Workers Admin' }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'mismatched permission group ID despite cosmetic Individual Workers Editor name',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { [`com.cloudflare.api.account.${ACCOUNT_ID}`]: { [PINNED_WORKER_RESOURCE_KEY]: '*' } },
          permission_groups: [{ id: 'ffffffffffffffffffffffffffffffff', name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'missing canonical permission group id (name-only payload)',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { [`com.cloudflare.api.account.${ACCOUNT_ID}`]: { [PINNED_WORKER_RESOURCE_KEY]: '*' } },
          permission_groups: [{ name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
        }],
      }),
      expectedCode: 'UNVERIFIED_CREDENTIAL_POLICY',
    },
    {
      label: 'permission group meta.scopes indicates account-wide com.cloudflare.api.account',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { [`com.cloudflare.api.account.${ACCOUNT_ID}`]: { [PINNED_WORKER_RESOURCE_KEY]: '*' } },
          permission_groups: [{
            id: PINNED_EDITOR_GROUP_ID,
            name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME,
            meta: { scopes: 'com.cloudflare.api.account' },
          }],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'extra permission group alongside Individual Workers Editor',
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { [`com.cloudflare.api.account.${ACCOUNT_ID}`]: { [PINNED_WORKER_RESOURCE_KEY]: '*' } },
          permission_groups: [
            { id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME },
            { id: LEGACY_WORKERS_SCRIPTS_READ_ID, name: 'Workers Scripts Read' },
          ],
        }],
      }),
      expectedCode: 'EXCESSIVE_PRIVILEGE',
    },
  ]

  for (const tc of negativeCases) {
    const { fetchImpl } = createMockCfFetch({ policyDetail: tc.policyDetail })
    const broker = createBroker({ fetchImpl })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === tc.expectedCode,
      `Expected ${tc.expectedCode} for case: ${tc.label}`
    )
  }

  // Flat guessed top-level worker key MUST also be rejected fail-closed even when pin matches policy
  {
    const accountBoundFlatKey = `com.cloudflare.edge.worker.account.${ACCOUNT_ID}.script.rblvnt-agents`
    const { fetchImpl, calls } = createMockCfFetch({
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { [accountBoundFlatKey]: '*' },
          permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
        }],
      }),
    })
    const broker = createBroker({
      fetchImpl,
      credentialPolicy: makePolicy({ cloudflareWorkerResourceKey: accountBoundFlatKey }),
    })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'UNVERIFIED_CREDENTIAL_POLICY'
    )
    assert.equal(calls.length, 0, 'Unverified flat schema must fail closed before network calls')
  }
})

test('#564 regression: rejects wrong-target and unknown-schema keys even when pin and policy match, requires live permission_groups and target binding', async () => {
  const basePolicyResult = resourceKey => makeValidPolicyDetail({
    policies: [{
      effect: 'allow',
      resources: {
        [`com.cloudflare.api.account.${ACCOUNT_ID}`]: {
          [resourceKey]: '*',
        },
      },
      permission_groups: [{ id: PINNED_EDITOR_GROUP_ID, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
    }],
  }).result

  // 1. Exact #564 repro #1: com.cloudflare.edge.worker.script.unrelated MUST be rejected even when pin === policy
  assert.throws(
    () => assertCloudflarePolicyBinding({
      policyResult: basePolicyResult('com.cloudflare.edge.worker.script.unrelated'),
      expectedTokenId: TOKEN_ID,
      expectedExpiresOn: EXPIRES_24H_ISO,
      accountId: ACCOUNT_ID,
      workerName: 'rblvnt-agents',
      expectedPermissionGroupId: PINNED_EDITOR_GROUP_ID,
      expectedWorkerResourceKey: 'com.cloudflare.edge.worker.script.unrelated',
      verifiedPermissionGroup: makeVerifiedPermissionGroup(),
    }),
    err => err.code === 'EXCESSIVE_PRIVILEGE'
  )
  {
    const { fetchImpl, calls } = createMockCfFetch({
      policyDetail: { success: true, result: basePolicyResult('com.cloudflare.edge.worker.script.unrelated') },
    })
    const broker = createBroker({
      fetchImpl,
      credentialPolicy: makePolicy({ cloudflareWorkerResourceKey: 'com.cloudflare.edge.worker.script.unrelated' }),
    })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'EXCESSIVE_PRIVILEGE'
    )
    assert.equal(calls.length, 0, 'Wrong-target key must fail closed before network calls')
  }

  // 2. Exact #564 repro #2: com.cloudflare.unknown.worker.scope and com.cloudflare.unknown.worker.rblvnt-agents MUST be rejected even when pin === policy
  for (const unknownKey of ['com.cloudflare.unknown.worker.scope', 'com.cloudflare.unknown.worker.rblvnt-agents']) {
    assert.throws(
      () => assertCloudflarePolicyBinding({
        policyResult: basePolicyResult(unknownKey),
        expectedTokenId: TOKEN_ID,
        expectedExpiresOn: EXPIRES_24H_ISO,
        accountId: ACCOUNT_ID,
        workerName: 'rblvnt-agents',
        expectedPermissionGroupId: PINNED_EDITOR_GROUP_ID,
        expectedWorkerResourceKey: unknownKey,
        verifiedPermissionGroup: makeVerifiedPermissionGroup(),
      }),
      err => err.code === 'UNVERIFIED_CREDENTIAL_POLICY',
      `Unknown schema ${unknownKey} must fail closed with UNVERIFIED_CREDENTIAL_POLICY`
    )
    const { fetchImpl, calls } = createMockCfFetch({
      policyDetail: { success: true, result: basePolicyResult(unknownKey) },
    })
    const broker = createBroker({
      fetchImpl,
      credentialPolicy: makePolicy({ cloudflareWorkerResourceKey: unknownKey }),
    })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'UNVERIFIED_CREDENTIAL_POLICY'
    )
    assert.equal(calls.length, 0)
  }

  // 3. Missing independent verifiedPermissionGroup in assertCloudflarePolicyBinding -> UNVERIFIED_CREDENTIAL_POLICY
  assert.throws(
    () => assertCloudflarePolicyBinding({
      policyResult: makeValidPolicyDetail().result,
      expectedTokenId: TOKEN_ID,
      expectedExpiresOn: EXPIRES_24H_ISO,
      accountId: ACCOUNT_ID,
      workerName: 'rblvnt-agents',
      expectedPermissionGroupId: PINNED_EDITOR_GROUP_ID,
      expectedWorkerResourceKey: PINNED_WORKER_RESOURCE_KEY,
    }),
    err => err.code === 'UNVERIFIED_CREDENTIAL_POLICY'
  )

  // 4. Independent live /tokens/permission_groups negative cases
  for (const tc of [
    { label: 'permission_groups HTTP 403', opts: { permissionGroupsStatus: 403 }, code: 'UNVERIFIED_CREDENTIAL_POLICY' },
    { label: 'pinned group ID absent from catalog', opts: { permissionGroupsBody: { success: true, result: [] } }, code: 'UNVERIFIED_CREDENTIAL_POLICY' },
    { label: 'live catalog maps pinned ID to broad com.cloudflare.api.account scope', opts: { permissionGroupsBody: { success: true, result: [makeVerifiedPermissionGroup({ scopes: ['com.cloudflare.api.account'] })] } }, code: 'EXCESSIVE_PRIVILEGE' },
    { label: 'live catalog maps pinned ID to unknown com.cloudflare.unknown.worker scope', opts: { permissionGroupsBody: { success: true, result: [makeVerifiedPermissionGroup({ scopes: ['com.cloudflare.unknown.worker'] })] } }, code: 'UNVERIFIED_CREDENTIAL_POLICY' },
    { label: 'live catalog maps pinned ID to broad Workers Editor role name', opts: { permissionGroupsBody: { success: true, result: [makeVerifiedPermissionGroup({ name: 'Workers Editor' })] } }, code: 'EXCESSIVE_PRIVILEGE' },
    { label: 'live catalog returns multiple scopes including broad scope', opts: { permissionGroupsBody: { success: true, result: [makeVerifiedPermissionGroup({ scopes: ['com.cloudflare.edge.worker.script', 'com.cloudflare.api.account'] })] } }, code: 'UNVERIFIED_CREDENTIAL_POLICY' },
  ]) {
    const { fetchImpl } = createMockCfFetch(tc.opts)
    const broker = createBroker({ fetchImpl })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === tc.code,
      `Expected ${tc.code} for ${tc.label}`
    )
  }

  // 5. Opaque 32-hex Worker ID requires canonical GET /accounts/{id}/workers/workers/rblvnt-agents verification
  const liveTag = '0123456789abcdef0123456789abcdef'
  const otherTag = 'fedcba9876543210fedcba9876543210'
  const opaqueKey = `com.cloudflare.edge.worker.script.${liveTag}`

  // 5a. Direct assertCloudflarePolicyBinding without verifiedTargetWorkerId -> UNVERIFIED_CREDENTIAL_POLICY
  assert.throws(
    () => assertCloudflarePolicyBinding({
      policyResult: basePolicyResult(opaqueKey),
      expectedTokenId: TOKEN_ID,
      expectedExpiresOn: EXPIRES_24H_ISO,
      accountId: ACCOUNT_ID,
      workerName: 'rblvnt-agents',
      expectedPermissionGroupId: PINNED_EDITOR_GROUP_ID,
      expectedWorkerResourceKey: opaqueKey,
      verifiedPermissionGroup: makeVerifiedPermissionGroup(),
    }),
    err => err.code === 'UNVERIFIED_CREDENTIAL_POLICY'
  )

  // 5b. Broker with opaque key when canonical Worker metadata endpoint is missing/404 -> UNVERIFIED_CREDENTIAL_POLICY
  {
    const { fetchImpl } = createMockCfFetch({
      policyDetail: { success: true, result: basePolicyResult(opaqueKey) },
    })
    const broker = createBroker({
      fetchImpl,
      credentialPolicy: makePolicy({ cloudflareWorkerResourceKey: opaqueKey }),
    })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'UNVERIFIED_CREDENTIAL_POLICY'
    )
  }

  // 5c. Broker with opaque key when canonical Worker metadata returns DIFFERENT id -> EXCESSIVE_PRIVILEGE
  {
    const { fetchImpl } = createMockCfFetch({
      policyDetail: { success: true, result: basePolicyResult(opaqueKey) },
      workerMetaStatus: 200,
      workerMetaBody: { success: true, result: { id: otherTag, name: 'rblvnt-agents' } },
    })
    const broker = createBroker({
      fetchImpl,
      credentialPolicy: makePolicy({ cloudflareWorkerResourceKey: opaqueKey }),
    })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'EXCESSIVE_PRIVILEGE'
    )
  }

  // 5d. Broker with opaque key when canonical Worker metadata independently & deploy-side confirms exact name + id (even with no tag/id on /settings!) -> PASSES (13 GETs)
  {
    const { fetchImpl, calls } = createMockCfFetch({
      policyDetail: { success: true, result: basePolicyResult(opaqueKey) },
      workerMetaStatus: 200,
      workerMetaBody: { success: true, result: { id: liveTag, name: 'rblvnt-agents' } },
      settingsBody: { success: true, result: { logpush: false, bindings: [{ type: 'd1', name: 'OBS' }] } },
    })
    const broker = createBroker({
      fetchImpl,
      credentialPolicy: makePolicy({ cloudflareWorkerResourceKey: opaqueKey }),
    })
    const res = await broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' })
    assert.equal(res.policyVerified, true)
    assert.equal(calls.length, 13)
    const canonicalCalls = calls.filter(c => c.pathname === `/client/v4/accounts/${ACCOUNT_ID}/workers/workers/rblvnt-agents`)
    assert.equal(canonicalCalls.length, 2, 'Must verify canonical Worker metadata with both verifier token and deploy token')
    assert.equal(canonicalCalls[0].auth, `Bearer ${VERIFIER_TOKEN}`)
    assert.equal(canonicalCalls[1].auth, `Bearer ${DEPLOY_TOKEN}`)
  }
})

test('#582 regression: accepts live read-only is_selectable=false catalog + canonical /workers/workers/{name} identity when /settings omits tag/id, and rejects conflicting/missing/wrong-target metadata', async () => {
  const liveEditorGroupId = '7e79ec33834341f28dd431ab73884400'
  const liveWorkerId = 'ae7640e3767a4aa786c34e044e047eda'
  const otherWorkerId = '11112222333344445555666677778888'
  const liveOpaqueKey = `com.cloudflare.edge.worker.script.${liveWorkerId}`

  const livePolicyDetail = makeValidPolicyDetail({
    policies: [{
      effect: 'allow',
      resources: {
        [`com.cloudflare.api.account.${ACCOUNT_ID}`]: {
          [liveOpaqueKey]: '*',
        },
      },
      permission_groups: [{ id: liveEditorGroupId, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
    }],
  })
  const livePolicyPin = makePolicy({
    cloudflareWorkerEditorPermissionGroupId: liveEditorGroupId,
    cloudflareWorkerResourceKey: liveOpaqueKey,
  })
  const liveReadOnlyPermGroup = makeVerifiedPermissionGroup({
    id: liveEditorGroupId,
    is_selectable: false,
  })

  // 1. Direct unit check: is_selectable=false is informational when ID/name/sole-scope match
  const validatedGroup = validateVerifiedCloudflarePermissionGroup({
    verifiedPermissionGroup: liveReadOnlyPermGroup,
    expectedPermissionGroupId: liveEditorGroupId,
    expectedScopePrefix: 'com.cloudflare.edge.worker.script',
  })
  assert.equal(validatedGroup.id, liveEditorGroupId)
  assert.equal(validatedGroup.name, REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME)
  assert.equal(validatedGroup.scope, 'com.cloudflare.edge.worker.script')
  assert.equal(validatedGroup.isSelectable, false)

  // 2. Direct unit check: canonical Worker metadata rejects missing id, missing name, malformed id, or wrong target name
  assert.throws(
    () => validateCanonicalCloudflareWorkerMetadata({ metadataResult: { name: 'rblvnt-agents' }, expectedWorkerName: 'rblvnt-agents' }),
    err => err.code === 'UNVERIFIED_CREDENTIAL_POLICY'
  )
  assert.throws(
    () => validateCanonicalCloudflareWorkerMetadata({ metadataResult: { id: liveWorkerId }, expectedWorkerName: 'rblvnt-agents' }),
    err => err.code === 'UNVERIFIED_CREDENTIAL_POLICY'
  )
  assert.throws(
    () => validateCanonicalCloudflareWorkerMetadata({ metadataResult: { id: 'not-a-valid-worker-id', name: 'rblvnt-agents' }, expectedWorkerName: 'rblvnt-agents' }),
    err => err.code === 'UNVERIFIED_CREDENTIAL_POLICY'
  )
  assert.throws(
    () => validateCanonicalCloudflareWorkerMetadata({ metadataResult: { id: liveWorkerId, name: 'other-worker' }, expectedWorkerName: 'rblvnt-agents' }),
    err => err.code === 'EXCESSIVE_PRIVILEGE'
  )

  // 3. Combined live Cloudflare shape (#581/#582): is_selectable=false + /settings with neither tag nor id + /workers/workers/rblvnt-agents returning { id, name } -> PASSES
  {
    const { fetchImpl, calls } = createMockCfFetch({
      permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
      policyDetail: livePolicyDetail,
      workerMetaStatus: 200,
      workerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
      settingsBody: {
        success: true,
        result: {
          logpush: false,
          bindings: [
            { type: 'd1', name: 'OBS' },
            { type: 'ai', name: 'AI' },
          ],
        },
      },
    })
    const broker = createBroker({ fetchImpl, credentialPolicy: livePolicyPin })
    const res = await broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' })
    assert.equal(res.policyVerified, true)
    assert.equal(res.verifiedPermissionGroupId, liveEditorGroupId)
    assert.equal(res.verifiedWorkerScope, 'com.cloudflare.edge.worker.script')
    assert.equal(calls.length, 13)
    assert.equal(calls.filter(c => c.pathname === '/client/v4/user/tokens/verify').length, 0)
  }

  // 4. Negative controls preserved even with live shapes:
  const liveNegativeCases = [
    {
      label: 'is_selectable=false with wrong role name still rejected',
      opts: {
        permissionGroupsBody: { success: true, result: [makeVerifiedPermissionGroup({ id: liveEditorGroupId, name: 'Workers Editor', is_selectable: false })] },
        workerMetaStatus: 200,
        workerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
      },
      code: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'verifier canonical metadata missing id',
      opts: {
        permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
        workerMetaStatus: 200,
        verifierWorkerMetaBody: { success: true, result: { name: 'rblvnt-agents' } },
        deployWorkerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
      },
      code: 'UNVERIFIED_CREDENTIAL_POLICY',
    },
    {
      label: 'verifier canonical metadata wrong target name even with matching id',
      opts: {
        permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
        workerMetaStatus: 200,
        verifierWorkerMetaBody: { success: true, result: { id: liveWorkerId, name: 'other-worker' } },
        deployWorkerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
      },
      code: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'deploy canonical metadata HTTP 403 / inaccessible',
      opts: {
        permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
        verifierWorkerMetaStatus: 200,
        verifierWorkerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
        deployWorkerMetaStatus: 403,
        deployWorkerMetaBody: { success: false },
      },
      code: 'CREDENTIAL_SCOPE_MISMATCH',
    },
    {
      label: 'deploy canonical metadata returns conflicting Worker id',
      opts: {
        permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
        verifierWorkerMetaStatus: 200,
        verifierWorkerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
        deployWorkerMetaStatus: 200,
        deployWorkerMetaBody: { success: true, result: { id: otherWorkerId, name: 'rblvnt-agents' } },
      },
      code: 'CREDENTIAL_POLICY_MISMATCH',
    },
    {
      label: 'deploy canonical metadata returns wrong target Worker name',
      opts: {
        permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
        verifierWorkerMetaStatus: 200,
        verifierWorkerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
        deployWorkerMetaStatus: 200,
        deployWorkerMetaBody: { success: true, result: { id: liveWorkerId, name: 'unrelated-worker' } },
      },
      code: 'EXCESSIVE_PRIVILEGE',
    },
    {
      label: 'optional settings tag conflicts with verified canonical Worker id',
      opts: {
        permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
        workerMetaStatus: 200,
        workerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
        settingsBody: { success: true, result: { tag: otherWorkerId, logpush: false, bindings: [] } },
      },
      code: 'CREDENTIAL_POLICY_MISMATCH',
    },
    {
      label: 'settings billing guard (logpush=true) still fails closed after canonical identity passes',
      opts: {
        permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
        workerMetaStatus: 200,
        workerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
        settingsBody: { success: true, result: { logpush: true, bindings: [] } },
      },
      code: 'BILLING_GUARD_FAILED',
    },
    {
      label: 'settings billing guard (forbidden paid binding) still fails closed after canonical identity passes',
      opts: {
        permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
        workerMetaStatus: 200,
        workerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
        settingsBody: { success: true, result: { logpush: false, bindings: [{ type: 'r2_bucket', name: 'PAID' }] } },
      },
      code: 'BILLING_GUARD_FAILED',
    },
  ]

  for (const tc of liveNegativeCases) {
    const { fetchImpl } = createMockCfFetch({
      policyDetail: livePolicyDetail,
      ...tc.opts,
    })
    const broker = createBroker({ fetchImpl, credentialPolicy: livePolicyPin })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === tc.code,
      `Expected ${tc.code} for #582 negative case: ${tc.label}`
    )
  }
})

test('#588 regression: accepts strict empty dns_zones HTTP 200 ONLY after exact Editor policy & target checks, records distinctly from 401/403, preserves 401/403 on other six, and rejects nonempty/contradictory/malformed payloads', async () => {
  const liveEditorGroupId = '7e79ec33834341f28dd431ab73884400'
  const liveWorkerId = 'ae7640e3767a4aa786c34e044e047eda'
  const liveOpaqueKey = `com.cloudflare.edge.worker.script.${liveWorkerId}`
  const emptyZonesPayload = {
    success: true,
    errors: [],
    messages: [],
    result: [],
    result_info: { page: 1, per_page: 1, total_pages: 0, count: 0, total_count: 0 },
  }

  const livePolicyDetail = makeValidPolicyDetail({
    policies: [{
      effect: 'allow',
      resources: {
        [`com.cloudflare.api.account.${ACCOUNT_ID}`]: {
          [liveOpaqueKey]: '*',
        },
      },
      permission_groups: [{ id: liveEditorGroupId, name: REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME }],
    }],
  })
  const livePolicyPin = makePolicy({
    cloudflareWorkerEditorPermissionGroupId: liveEditorGroupId,
    cloudflareWorkerResourceKey: liveOpaqueKey,
  })
  const liveReadOnlyPermGroup = makeVerifiedPermissionGroup({
    id: liveEditorGroupId,
    is_selectable: false,
  })

  // 1. Direct unit checks for isStrictEmptyCloudflareZonesResponse
  assert.equal(isStrictEmptyCloudflareZonesResponse(emptyZonesPayload), true)
  assert.equal(
    isStrictEmptyCloudflareZonesResponse({ success: true, errors: [], result: [], result_info: { count: 0, total_count: 0 } }),
    true
  )
  for (const invalid of [
    null,
    undefined,
    [],
    { success: false, errors: [], result: [], result_info: { count: 0, total_count: 0 } },
    { success: true, errors: [{ code: 10000, message: 'err' }], result: [], result_info: { count: 0, total_count: 0 } },
    { success: true, result: [], result_info: { count: 0, total_count: 0 } },
    { success: true, errors: [], result: [{ id: 'z1' }], result_info: { count: 1, total_count: 1 } },
    { success: true, errors: [], result: [{ id: 'z1' }], result_info: { count: 0, total_count: 0 } },
    { success: true, errors: [], result: [], result_info: { count: 1, total_count: 0 } },
    { success: true, errors: [], result: [], result_info: { count: 0, total_count: 1 } },
    { success: true, errors: [], result: [], result_info: { count: 0, total_count: 0, total_pages: 1 } },
    { success: true, errors: [], result: [], result_info: { count: '0', total_count: '0' } },
    { success: true, errors: [], result: [], result_info: { count: 0 } },
    { success: true, errors: [], result: [] },
  ]) {
    assert.equal(isStrictEmptyCloudflareZonesResponse(invalid), false, `Must reject invalid zones payload: ${JSON.stringify(invalid)}`)
  }

  // 2. Exact NUKie Scope.cmd receipt (#588):
  //    Billing 403, dns_zones 200 (strict empty), D1 401, account_tokens 403, R2 403, KV 401, queues 403,
  //    is_selectable=false catalog, canonical Worker metadata 200 exact match, settings 200 logpush=false.
  {
    const { fetchImpl, calls } = createMockCfFetch({
      permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
      policyDetail: livePolicyDetail,
      workerMetaStatus: 200,
      workerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
      probeStatuses: {
        billing: 403,
        dns_zones: 200,
        d1_admin: 401,
        account_tokens: 403,
        r2_buckets: 403,
        kv_namespaces: 401,
        queues: 403,
      },
      probeBodies: {
        dns_zones: emptyZonesPayload,
      },
      settingsBody: {
        success: true,
        result: {
          logpush: false,
          bindings: [
            { type: 'd1', name: 'OBS' },
            { type: 'ai', name: 'AI' },
          ],
        },
      },
    })
    const broker = createBroker({ fetchImpl, credentialPolicy: livePolicyPin })
    const res = await broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' })
    assert.equal(res.policyVerified, true)
    assert.equal(res.verifiedPermissionGroupId, liveEditorGroupId)
    assert.equal(res.verifiedWorkerScope, 'com.cloudflare.edge.worker.script')
    assert.deepEqual(
      res.verifiedDeniedCapabilities,
      ['billing', 'd1_admin', 'account_tokens', 'r2_buckets', 'kv_namespaces', 'queues'],
      'Explicit 401/403 denials must exclude dns_zones HTTP 200 empty-list result'
    )
    assert.deepEqual(
      res.verifiedNoVisibleResources,
      ['dns_zones'],
      'dns_zones HTTP 200 strict empty-list must be recorded distinctly from 401/403 denials'
    )
    assert.deepEqual(res.capabilityProbeOutcomes.dns_zones, {
      outcome: 'no_zones_visible',
      httpStatus: 200,
      resultLength: 0,
      count: 0,
      totalCount: 0,
      errorsLength: 0,
    })
    assert.deepEqual(res.capabilityProbeOutcomes.billing, { outcome: 'denied', httpStatus: 403 })
    assert.deepEqual(res.capabilityProbeOutcomes.d1_admin, { outcome: 'denied', httpStatus: 401 })
    assert.deepEqual(res.capabilityProbeOutcomes.kv_namespaces, { outcome: 'denied', httpStatus: 401 })
    assert.equal(calls.length, 13)
    assert.equal(calls.filter(c => c.pathname === '/client/v4/user/tokens/verify').length, 0)
  }

  // 3. Empty dns_zones HTTP 200 MUST NEVER bypass failed independent policy validation
  {
    const { fetchImpl, calls } = createMockCfFetch({
      permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
      policyDetail: makeValidPolicyDetail({
        policies: [{
          effect: 'allow',
          resources: { [`com.cloudflare.api.account.${ACCOUNT_ID}`]: '*' },
          permission_groups: [{ id: LEGACY_WORKERS_SCRIPTS_WRITE_ID, name: 'Workers Scripts Write' }],
        }],
      }),
      workerMetaStatus: 200,
      workerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
      probeStatuses: { dns_zones: 200 },
      probeBodies: { dns_zones: emptyZonesPayload },
    })
    const broker = createBroker({ fetchImpl, credentialPolicy: livePolicyPin })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'EXCESSIVE_PRIVILEGE'
    )
    assert.equal(calls.filter(c => c.pathname === '/client/v4/zones').length, 0, 'Must fail independent policy before probing /zones')
  }

  // 4. All other 6 forbidden probes MUST preserve strict 401/403 even when returning HTTP 200 with strict empty-list JSON!
  for (const otherCap of ['billing', 'd1_admin', 'account_tokens', 'r2_buckets', 'kv_namespaces', 'queues']) {
    const { fetchImpl } = createMockCfFetch({
      permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
      policyDetail: livePolicyDetail,
      workerMetaStatus: 200,
      workerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
      probeStatuses: { dns_zones: 200, [otherCap]: 200 },
      probeBodies: { dns_zones: emptyZonesPayload, [otherCap]: emptyZonesPayload },
    })
    const broker = createBroker({ fetchImpl, credentialPolicy: livePolicyPin })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'EXCESSIVE_PRIVILEGE',
      `Forbidden probe ${otherCap} MUST reject HTTP 200 even with empty-list payload`
    )
  }

  // 5. Reject nonempty, contradictory, missing, malformed, error, or non-200/401/403 dns_zones responses
  const badDnsZoneCases = [
    { label: 'nonempty zone list (1 zone)', status: 200, body: { success: true, errors: [], result: [{ id: 'zone-1', name: 'rblvnt.com' }], result_info: { count: 1, total_count: 1 } } },
    { label: 'contradictory nonempty result with zero counts', status: 200, body: { success: true, errors: [], result: [{ id: 'zone-1' }], result_info: { count: 0, total_count: 0 } } },
    { label: 'contradictory count=1 with empty result', status: 200, body: { success: true, errors: [], result: [], result_info: { count: 1, total_count: 0 } } },
    { label: 'contradictory total_count=1 with empty result', status: 200, body: { success: true, errors: [], result: [], result_info: { count: 0, total_count: 1 } } },
    { label: 'contradictory total_pages=1 with zero counts', status: 200, body: { success: true, errors: [], result: [], result_info: { count: 0, total_count: 0, total_pages: 1 } } },
    { label: 'string counts instead of numeric zero', status: 200, body: { success: true, errors: [], result: [], result_info: { count: '0', total_count: '0' } } },
    { label: 'missing result_info', status: 200, body: { success: true, errors: [], result: [] } },
    { label: 'missing total_count in result_info', status: 200, body: { success: true, errors: [], result: [], result_info: { count: 0 } } },
    { label: 'missing errors array', status: 200, body: { success: true, result: [], result_info: { count: 0, total_count: 0 } } },
    { label: 'nonempty errors array', status: 200, body: { success: true, errors: [{ code: 10000, message: 'Unexpected error' }], result: [], result_info: { count: 0, total_count: 0 } } },
    { label: 'success=false on HTTP 200', status: 200, body: { success: false, errors: [], result: [], result_info: { count: 0, total_count: 0 } } },
    { label: 'malformed non-JSON body', status: 200, body: '<html>unexpected</html>' },
    { label: 'empty body string', status: 200, body: '' },
    { label: 'HTTP 500 server error on dns_zones', status: 500, body: emptyZonesPayload },
    { label: 'HTTP 204 no content on dns_zones', status: 204, body: '' },
  ]

  for (const tc of badDnsZoneCases) {
    const { fetchImpl } = createMockCfFetch({
      permissionGroupsBody: { success: true, result: [liveReadOnlyPermGroup] },
      policyDetail: livePolicyDetail,
      workerMetaStatus: 200,
      workerMetaBody: { success: true, result: { id: liveWorkerId, name: 'rblvnt-agents' } },
      probeStatuses: { dns_zones: tc.status },
      probeBodies: { dns_zones: tc.body },
    })
    const broker = createBroker({ fetchImpl, credentialPolicy: livePolicyPin })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'EXCESSIVE_PRIVILEGE',
      `Expected EXCESSIVE_PRIVILEGE for bad dns_zones case: ${tc.label}`
    )
  }
})

test('#562 missing provider schema evidence, distinct verifier, bounded expiry, and billing guards fail closed', async () => {
  // 1. Missing pinned permission group ID or worker resource key fails closed BEFORE any network call
  for (const missingField of ['cloudflareWorkerEditorPermissionGroupId', 'cloudflareWorkerResourceKey']) {
    const { fetchImpl, calls } = createMockCfFetch()
    const broker = createBroker({
      fetchImpl,
      credentialPolicy: makePolicy({ [missingField]: '' }),
    })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'UNVERIFIED_CREDENTIAL_POLICY',
      `Missing ${missingField} must fail closed with UNVERIFIED_CREDENTIAL_POLICY`
    )
    assert.equal(calls.length, 0, `Missing ${missingField} must fail closed before network calls`)
  }

  // 2. Configuring legacy broad permission group IDs or account-wide resource key in policy pin fails closed
  for (const legacyId of FORBIDDEN_CF_LEGACY_PERMISSION_GROUP_IDS) {
    assert.throws(
      () => validatePinnedCloudflareWorkerSchema({
        accountId: ACCOUNT_ID,
        workerName: 'rblvnt-agents',
        permissionGroupId: legacyId,
        workerResourceKey: PINNED_WORKER_RESOURCE_KEY,
      }),
      err => err.code === 'EXCESSIVE_PRIVILEGE'
    )
  }
  assert.throws(
    () => validatePinnedCloudflareWorkerSchema({
      accountId: ACCOUNT_ID,
      workerName: 'rblvnt-agents',
      permissionGroupId: PINNED_EDITOR_GROUP_ID,
      workerResourceKey: `com.cloudflare.api.account.${ACCOUNT_ID}`,
    }),
    err => err.code === 'EXCESSIVE_PRIVILEGE'
  )

  // 3. Shared deploy & verifier token rejected
  {
    const { fetchImpl, calls } = createMockCfFetch()
    const broker = createBroker({ fetchImpl, verifierToken: DEPLOY_TOKEN })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'SHARED_CREDENTIAL'
    )
    assert.equal(calls.length, 0)
  }

  // 4. Unbounded expiry (>90d or missing expires_on) rejected
  {
    const { fetchImpl } = createMockCfFetch({
      accountVerifyBody: { success: true, result: { id: TOKEN_ID, status: 'active' } },
    })
    const broker = createBroker({ fetchImpl })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'CREDENTIAL_UNBOUNDED'
    )
  }

  // 5. Billing guard (logpush or forbidden paid binding) still fails closed
  {
    const { fetchImpl } = createMockCfFetch({
      settingsBody: { success: true, result: { logpush: true, bindings: [] } },
    })
    const broker = createBroker({ fetchImpl })
    await assert.rejects(
      () => broker.acquireCloudflareDeployToken({ workerName: 'rblvnt-agents', scope: 'worker_deploy_only' }),
      err => err.code === 'BILLING_GUARD_FAILED'
    )
  }
})

test('#562 CLI fails closed before startup when verified Cloudflare schema pins are absent, broad, unrelated, or unknown, while disabled mode is unchanged', async () => {
  await withTempDir(async dir => {
    const dbPath = path.join(dir, 'cli-562.sqlite')
    const runnerKeyFile = path.join(dir, 'runner-562.pem')
    const readerKeyFile = path.join(dir, 'reader-562.pem')
    fs.writeFileSync(runnerKeyFile, TEST_GH_PEM, { mode: 0o600 })
    fs.writeFileSync(readerKeyFile, TEST_GH_READER_PEM, { mode: 0o600 })
    const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, CODE_ROOT)
    const baseEnabledEnv = {
      PATH: process.env.PATH || '',
      RELEASE_DISPATCHER_ENABLED: 'true',
      RELEASE_TRUSTED_RUNNER: 'true',
      RELEASE_RUNNER_HOST: '127.0.0.1',
      RELEASE_RUNNER_PORT: '0',
      RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT,
      RELEASE_TRUSTED_COMMIT_SHA: '0c4735d73cabc6c25e370b589821b02967609637',
      RELEASE_TRUSTED_MANIFEST_SHA256: manifest.manifestSha256,
      RELEASE_STATE_DB_PATH: dbPath,
      RELEASE_GITHUB_APP_ID: '6434820',
      RELEASE_GITHUB_INSTALLATION_ID: '198588985',
      RELEASE_GITHUB_PRIVATE_KEY_FILE: runnerKeyFile,
      RELEASE_GITHUB_READER_APP_ID: '6434857',
      RELEASE_GITHUB_READER_INSTALLATION_ID: '198590164',
      RELEASE_GITHUB_READER_PRIVATE_KEY_FILE: readerKeyFile,
      RELEASE_CLOUDFLARE_ACCOUNT_ID: ACCOUNT_ID,
      RELEASE_CLOUDFLARE_TOKEN_ID: TOKEN_ID,
      RELEASE_CLOUDFLARE_WORKER_EDITOR_PERMISSION_GROUP_ID: PINNED_EDITOR_GROUP_ID,
      RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY: PINNED_WORKER_RESOURCE_KEY,
      RELEASE_CLOUDFLARE_API_TOKEN: DEPLOY_TOKEN,
      RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN: VERIFIER_TOKEN,
      RELEASE_LAB_AUDIT_TOKEN: 'lab-fixture-token-0123456789abcdef',
    }

    // Missing pinned permission group ID -> PROVIDER_CONFIG_MISSING
    await assert.rejects(
      () => startReleaseRunnerCli({
        env: { ...baseEnabledEnv, RELEASE_CLOUDFLARE_WORKER_EDITOR_PERMISSION_GROUP_ID: '' },
        argv: ['--check-config'],
        stdout: { write() {} },
      }),
      err => err.code === 'PROVIDER_CONFIG_MISSING' && /RELEASE_CLOUDFLARE_WORKER_EDITOR_PERMISSION_GROUP_ID/.test(err.message)
    )

    // Missing pinned worker resource key -> PROVIDER_CONFIG_MISSING
    await assert.rejects(
      () => startReleaseRunnerCli({
        env: { ...baseEnabledEnv, RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY: '' },
        argv: ['--check-config'],
        stdout: { write() {} },
      }),
      err => err.code === 'PROVIDER_CONFIG_MISSING' && /RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY/.test(err.message)
    )

    // Legacy broad Workers Scripts Write ID -> EXCESSIVE_PRIVILEGE
    await assert.rejects(
      () => startReleaseRunnerCli({
        env: { ...baseEnabledEnv, RELEASE_CLOUDFLARE_WORKER_EDITOR_PERMISSION_GROUP_ID: LEGACY_WORKERS_SCRIPTS_WRITE_ID },
        argv: ['--check-config'],
        stdout: { write() {} },
      }),
      err => err.code === 'EXCESSIVE_PRIVILEGE'
    )

    // Account-wide resource key -> EXCESSIVE_PRIVILEGE
    await assert.rejects(
      () => startReleaseRunnerCli({
        env: { ...baseEnabledEnv, RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY: `com.cloudflare.api.account.${ACCOUNT_ID}` },
        argv: ['--check-config'],
        stdout: { write() {} },
      }),
      err => err.code === 'EXCESSIVE_PRIVILEGE'
    )

    // #564 wrong-target Worker key -> EXCESSIVE_PRIVILEGE
    await assert.rejects(
      () => startReleaseRunnerCli({
        env: { ...baseEnabledEnv, RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY: 'com.cloudflare.edge.worker.script.unrelated' },
        argv: ['--check-config'],
        stdout: { write() {} },
      }),
      err => err.code === 'EXCESSIVE_PRIVILEGE'
    )

    // #564 unknown-schema Worker key -> UNVERIFIED_CREDENTIAL_POLICY
    await assert.rejects(
      () => startReleaseRunnerCli({
        env: { ...baseEnabledEnv, RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY: 'com.cloudflare.unknown.worker.scope' },
        argv: ['--check-config'],
        stdout: { write() {} },
      }),
      err => err.code === 'UNVERIFIED_CREDENTIAL_POLICY'
    )

    // Valid combined #64 + #65 enabled config passes --check-config cleanly
    let okOut = ''
    const okRes = await startReleaseRunnerCli({
      env: baseEnabledEnv,
      argv: ['--check-config'],
      stdout: { write(s) { okOut += s } },
    })
    assert.equal(okRes.exited, true)
    assert.equal(okRes.code, 0)
    assert.equal(JSON.parse(okOut.trim()).providersConfigured, true)

    // Disabled startup requires ZERO Cloudflare schema pins or credentials
    let out = ''
    const disabled = await startReleaseRunnerCli({
      env: {
        RELEASE_DISPATCHER_ENABLED: 'false',
        RELEASE_STATE_DB_PATH: dbPath,
        RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT,
      },
      argv: ['--check-config'],
      stdout: { write(s) { out += s } },
    })
    assert.equal(disabled.exited, true)
    assert.equal(disabled.code, 0)
    const parsed = JSON.parse(out.trim())
    assert.equal(parsed.ok, true)
    assert.equal(parsed.enabled, false)
    assert.equal(parsed.providersConfigured, false)
  })
})
