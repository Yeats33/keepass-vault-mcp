import { createServer } from "node:http"

const OWNER = "synthetic-owner-token-0123456789abcdef"
const SECRET = "synthetic-secret-MUST-NOT-LEAK"
const REQUEST_ID = "1".repeat(32)
const FINGERPRINT = "a".repeat(64)
const DIGEST = "b".repeat(64)
const CAPABILITY = "v1.synthetic-capability-value-that-must-not-leak"

function json(response, status, value) {
  const body = Buffer.from(JSON.stringify(value))
  response.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": String(body.length),
  })
  response.end(body)
}

function request(now, state = "pending") {
  return {
    request_id: REQUEST_ID,
    subject: "agent:alpha",
    task_id: "task-1",
    session_id: "session-1",
    operation: "rotate",
    resource: "synthetic:resource",
    entry_fingerprint: FINGERPRINT,
    request_digest: DIGEST,
    budget: 7,
    risk: "high",
    expires_at: now + 120,
    requested_at: now,
    state,
    label: "synthetic label",
  }
}

export async function startMockPortal() {
  const seen = []
  let state = "pending"
  const server = createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const body = Buffer.concat(chunks).toString("utf8")
    seen.push({
      method: req.method,
      path: req.url,
      owner: req.headers["x-kv-owner-confirmation"] || "",
      body,
    })
    const now = Math.floor(Date.now() / 1000)
    if (req.method === "POST" && req.url === "/api/requests") {
      let value
      try {
        value = JSON.parse(body)
      } catch {
        return json(res, 400, { status: "invalid" })
      }
      if (value.capability !== CAPABILITY || value.nonce !== "c".repeat(32)) {
        return json(res, 403, { status: "denied" })
      }
      return json(res, 201, request(now))
    }
    if (req.headers["x-kv-owner-confirmation"] !== OWNER) {
      return json(res, 403, { status: "denied" })
    }
    if (req.method === "GET" && req.url === "/api/requests") {
      return json(res, 200, { requests: [request(now, state)] })
    }
    if (req.method === "GET" && req.url === `/api/requests/${REQUEST_ID}`) {
      return json(res, 200, request(now, state))
    }
    if (req.method === "GET" && req.url === "/api/metadata") {
      return json(res, 200, {
        metadata: [{ entry_fingerprint: FINGERPRINT, label: "synthetic", tags: ["one"],
          updated_at: now }],
      })
    }
    if (req.method === "GET" && req.url === "/api/audit") {
      return json(res, 200, {
        audit: [{ ts: now, request_id: REQUEST_ID, event: "requested",
          operation: "rotate", entry_fingerprint: FINGERPRINT }],
      })
    }
    if (req.method === "POST" && req.url === `/api/requests/${REQUEST_ID}/decision`) {
      const value = JSON.parse(body)
      if (!["approve", "deny", "revoke"].includes(value.decision)) {
        return json(res, 403, { status: "denied" })
      }
      if (state === "pending" && value.decision === "approve") state = "approved"
      else if (state === "pending" && value.decision === "deny") state = "denied"
      else if (["pending", "approved"].includes(state) && value.decision === "revoke") {
        state = "revoked"
      } else return json(res, 409, { status: "conflict" })
      return json(res, 200, request(now, state))
    }
    if (req.method === "POST" && req.url === `/api/requests/${REQUEST_ID}/execute`) {
      if (state !== "approved") return json(res, 409, { status: "conflict" })
      state = "executed"
      return json(res, 200, {
        status: "executed",
        request: { request_id: REQUEST_ID, operation: "rotate", state },
        execution: { status: "simulated", detail_code: "mock_ok" },
      })
    }
    if (req.method === "PUT" && req.url === `/api/metadata/${FINGERPRINT}`) {
      const value = JSON.parse(body)
      if (!["label", "tags"].every((key) => key in value)) {
        return json(res, 403, { status: "denied" })
      }
      return json(res, 200, {
        entry_fingerprint: FINGERPRINT,
        label: value.label,
        tags: value.tags,
        updated_at: now,
      })
    }
    return json(res, 404, { status: "not_found" })
  })
  await new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", resolve)
  })
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    seen,
    state: () => state,
    close: () => new Promise((resolve) => server.close(resolve)),
  }
}

export { OWNER, SECRET, REQUEST_ID, FINGERPRINT, CAPABILITY }
