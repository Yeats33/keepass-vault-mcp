import assert from "node:assert/strict"
import { chmodSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import test from "node:test"

import {
  createApprovalProxyServer,
  createApprovalTools,
} from "../lib/proxy.mjs"
import {
  CAPABILITY,
  FINGERPRINT,
  OWNER,
  REQUEST_ID,
  SECRET,
  startMockPortal,
} from "./mock.mjs"

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", resolve)
  })
  return `http://127.0.0.1:${server.address().port}`
}

async function close(server) {
  await new Promise((resolve) => server.close(resolve))
}

function ownerFile(directory, mode = 0o600) {
  const file = path.join(directory, "owner-token")
  writeFileSync(file, `${OWNER}\n`, { mode })
  chmodSync(file, mode)
  return file
}

test("page proxy injects the owner token, never exposes it, and enforces routes", async () => {
  const directory = mkdtempSync(path.join(tmpdir(), "kv-magpie-"))
  const portal = await startMockPortal()
  const server = createApprovalProxyServer({
    approvalPortalUrl: portal.url,
    ownerTokenFile: ownerFile(directory),
    timeoutMs: 2000,
  })
  const base = await listen(server)
  try {
    const health = await fetch(`${base}/api/health`)
    assert.equal(health.status, 200)
    assert.deepEqual(await health.json(), { status: "ok" })

    const listed = await fetch(`${base}/api/requests`)
    assert.equal(listed.status, 200)
    const listedText = await listed.text()
    assert.match(listedText, new RegExp(REQUEST_ID))
    assert.ok(!listedText.includes(OWNER))
    assert.ok(!listedText.includes(SECRET))
    assert.ok(!listedText.includes(CAPABILITY))

    const approved = await fetch(`${base}/api/requests/${REQUEST_ID}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision: "approve" }),
    })
    assert.equal(approved.status, 200)
    assert.equal((await approved.json()).state, "approved")
    const executed = await fetch(`${base}/api/requests/${REQUEST_ID}/execute`, {
      method: "POST",
    })
    assert.equal(executed.status, 200)
    assert.equal((await executed.json()).request.state, "executed")

    const metadata = await fetch(`${base}/api/metadata/${FINGERPRINT}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label: "synthetic", tags: ["one"] }),
    })
    assert.equal(metadata.status, 200)
    assert.equal((await metadata.json()).label, "synthetic")

    const audit = await fetch(`${base}/api/audit`)
    assert.equal(audit.status, 200)
    assert.equal((await audit.json()).audit[0].event, "requested")

    const upstreamCalls = portal.seen.length
    const forged = await fetch(`${base}/api/requests`, {
      headers: { "X-KV-Owner-Confirmation": "forged" },
    })
    assert.equal(forged.status, 403)
    assert.equal(portal.seen.length, upstreamCalls)

    for (const target of ["/api/requests?x=1", "/api/requests%2f1", "/api/unknown"]) {
      const response = await fetch(`${base}${target}`)
      assert.ok([403, 405].includes(response.status))
    }

    const oversized = await fetch(`${base}/api/requests/${REQUEST_ID}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ padding: "x".repeat(17 * 1024) }),
    })
    assert.equal(oversized.status, 413)

    const bodyOnExecute = await fetch(`${base}/api/requests/${REQUEST_ID}/execute`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    })
    assert.equal(bodyOnExecute.status, 403)

    for (const record of portal.seen) {
      assert.equal(record.owner, OWNER)
      assert.ok(!JSON.stringify(record).includes("forged"))
    }
  } finally {
    await close(server)
    await portal.close()
  }
})

test("capability submission is metadata-only and returns no capability", async () => {
  const directory = mkdtempSync(path.join(tmpdir(), "kv-magpie-"))
  const portal = await startMockPortal()
  const server = createApprovalProxyServer({
    approvalPortalUrl: portal.url,
    ownerTokenFile: ownerFile(directory),
  })
  const base = await listen(server)
  try {
    const now = Math.floor(Date.now() / 1000)
    const input = {
      capability: CAPABILITY,
      nonce: "c".repeat(32),
      subject: "agent:alpha",
      task_id: "task-1",
      session_id: "session-1",
      operation: "rotate",
      resource: "synthetic:resource",
      entry_fingerprint: FINGERPRINT,
      budget: 7,
      expires_at: now + 120,
      label: "synthetic",
    }
    const response = await fetch(`${base}/api/requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(input),
    })
    assert.equal(response.status, 201)
    const text = await response.text()
    assert.ok(!text.includes(CAPABILITY))
    assert.ok(!text.includes(OWNER))
    assert.equal(JSON.parse(text).state, "pending")
    assert.equal(portal.seen.at(-1).owner, "")
    assert.ok(!portal.seen.at(-1).body.includes("password"))

    const secretField = await fetch(`${base}/api/requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...input, nonce: "d".repeat(32), password: SECRET }),
    })
    assert.equal(secretField.status, 400)
    assert.ok(!(await secretField.text()).includes(SECRET))

    const tools = createApprovalTools({ approvalPortalUrl: portal.url })
    const result = await tools.tool.keepass_approval_request.execute(input)
    assert.equal(result.request_id, REQUEST_ID)
    assert.ok(!JSON.stringify(result).includes(CAPABILITY))
    assert.ok(!JSON.stringify(result).includes(SECRET))
  } finally {
    await close(server)
    await portal.close()
  }
})

test("owner file must be private and may not be a symlink", async () => {
  const directory = mkdtempSync(path.join(tmpdir(), "kv-magpie-"))
  const portal = await startMockPortal()
  const file = ownerFile(directory, 0o644)
  const server = createApprovalProxyServer({
    approvalPortalUrl: portal.url,
    ownerTokenFile: file,
  })
  const base = await listen(server)
  try {
    const response = await fetch(`${base}/api/requests`)
    assert.equal(response.status, 503)
    assert.ok(!(await response.text()).includes(OWNER))

    chmodSync(file, 0o600)
    const link = path.join(directory, "owner-link")
    symlinkSync(file, link)
    await close(server)
    const linked = createApprovalProxyServer({
      approvalPortalUrl: portal.url,
      ownerTokenFile: link,
    })
    const linkedBase = await listen(linked)
    try {
      const response = await fetch(`${linkedBase}/api/requests`)
      assert.equal(response.status, 503)
    } finally {
      await close(linked)
    }
  } finally {
    await portal.close()
  }
})

test("remote portal configuration is rejected before listening", () => {
  assert.throws(() => createApprovalProxyServer({
    approvalPortalUrl: "https://example.invalid",
  }))
  assert.throws(() => createApprovalProxyServer({
    approvalPortalUrl: "http://127.0.0.1:18766/path",
  }))
  assert.throws(() => createApprovalProxyServer({
    approvalPortalUrl: "http://127.0.0.1:18766?token=x",
  }))
})
