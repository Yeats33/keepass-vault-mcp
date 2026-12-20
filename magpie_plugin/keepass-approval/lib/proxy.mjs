import { createServer } from "node:http"
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  openSync,
  readSync,
} from "node:fs"
import path from "node:path"

const DEFAULT_PORTAL_URL = "http://127.0.0.1:18766"
const DEFAULT_PORT = 18767
const DEFAULT_TIMEOUT_MS = 5000
const MAX_BODY = 16 * 1024
const MAX_UPSTREAM = 256 * 1024
const MAX_TOKEN_FILE = 4096
const MAX_LABEL = 80
const REQUEST_ID = /^[0-9a-f]{32}$/
const FINGERPRINT = /^[0-9a-f]{64}$/
const NONCE = /^[0-9a-f]{32,128}$/
const IDENTIFIER = /^[A-Za-z0-9._:-]{1,128}$/
const OPERATIONS = new Set([
  "use",
  "rotate",
  "delete",
  "rename",
  "clear_notes",
  "reset_username",
  "disable_autotype",
  "remove_additions",
  "create",
  "field",
  "note",
  "attachment",
  "version",
])
const EXTRA_FORBIDDEN = [
  "password",
  "passphrase",
  "secret",
  "private_key",
  "credential",
  "username",
  "notes",
]

class HttpFailure extends Error {
  constructor(status, code) {
    super("approval request refused")
    this.status = status
    this.code = code
  }
}

function fail(status, code = "denied") {
  throw new HttpFailure(status, code)
}

function localPortalUrl(raw = DEFAULT_PORTAL_URL) {
  if (typeof raw !== "string" || raw.length < 1 || raw.length > 256) {
    fail(500, "invalid_configuration")
  }
  let url
  try {
    url = new URL(raw)
  } catch {
    fail(500, "invalid_configuration")
  }
  if (
    url.protocol !== "http:" ||
    url.username !== "" ||
    url.password !== "" ||
    url.search !== "" ||
    url.hash !== "" ||
    url.pathname !== "/" ||
    url.hostname !== "127.0.0.1"
  ) {
    fail(500, "invalid_configuration")
  }
  return url.origin
}

function localPort(raw, fallback, allowZero = false) {
  const value = raw === undefined || raw === null || raw === "" ? fallback : Number(raw)
  const minimum = allowZero ? 0 : 1
  if (!Number.isInteger(value) || value < minimum || value > 65535) {
    fail(500, "invalid_configuration")
  }
  return value
}

function timeoutValue(raw) {
  const value = raw === undefined || raw === null || raw === "" ? DEFAULT_TIMEOUT_MS : Number(raw)
  if (!Number.isInteger(value) || value < 500 || value > 30000) {
    fail(500, "invalid_configuration")
  }
  return value
}

function ownerTokenFile(raw) {
  if (raw === undefined || raw === null || raw === "") return ""
  if (typeof raw !== "string" || raw.length > 4096 || !path.isAbsolute(raw)) {
    return ""
  }
  return raw
}

function readOwnerToken(file) {
  if (typeof file !== "string" || !path.isAbsolute(file) || file.length > 4096) {
    fail(503, "owner_confirmation_unavailable")
  }
  const flags =
    fsConstants.O_RDONLY |
    (fsConstants.O_NOFOLLOW ?? 0) |
    (fsConstants.O_NONBLOCK ?? 0)
  let fd
  try {
    fd = openSync(file, flags)
    const info = fstatSync(fd)
    const uid = typeof process.geteuid === "function" ? process.geteuid() : info.uid
    if (
      !info.isFile() ||
      info.nlink !== 1 ||
      info.uid !== uid ||
      (info.mode & 0o077) !== 0 ||
      info.size < 1 ||
      info.size > MAX_TOKEN_FILE
    ) {
      fail(503, "owner_confirmation_unavailable")
    }
    const buffer = Buffer.alloc(MAX_TOKEN_FILE + 1)
    const length = readSync(fd, buffer, 0, buffer.length, null)
    if (length < 1 || length > MAX_TOKEN_FILE) {
      fail(503, "owner_confirmation_unavailable")
    }
    const token = buffer.subarray(0, length).toString("utf8").trim()
    if (!/^[\x21-\x7e]{24,256}$/.test(token)) {
      fail(503, "owner_confirmation_unavailable")
    }
    return token
  } catch (error) {
    if (error instanceof HttpFailure) throw error
    fail(503, "owner_confirmation_unavailable")
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd)
      } catch {
        // Closing a private descriptor cannot grant access or change state.
      }
    }
  }
}

function sendJson(response, status, value) {
  const data = Buffer.from(JSON.stringify(value), "utf8")
  try {
    response.writeHead(status, {
      "Content-Type": "application/json",
      "Content-Length": String(data.length),
      "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      Connection: "close",
    })
    response.end(data)
  } catch {
    response.destroy()
  }
}

function localHost(hostHeader, port) {
  if (typeof hostHeader !== "string" || hostHeader.length < 1 || hostHeader.length > 256) {
    return false
  }
  try {
    const url = new URL(`http://${hostHeader}`)
    const actualPort = Number(url.port || "80")
    return (
      (url.hostname === "127.0.0.1" || url.hostname === "localhost") &&
      url.username === "" &&
      url.password === "" &&
      url.pathname === "/" &&
      url.search === "" &&
      url.hash === "" &&
      actualPort === port
    )
  } catch {
    return false
  }
}

async function readLimited(stream, limit, status = 413) {
  const chunks = []
  let total = 0
  for await (const chunk of stream) {
    total += chunk.length
    if (total > limit) fail(status, status === 413 ? "too_large" : "upstream_error")
    chunks.push(chunk)
  }
  return Buffer.concat(chunks, total)
}

async function readUpstream(response, limit) {
  const reader = response.body?.getReader()
  if (!reader) return Buffer.alloc(0)
  const chunks = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > limit) {
      try {
        await reader.cancel()
      } catch {
        // The response is discarded either way.
      }
      fail(502, "upstream_error")
    }
    chunks.push(Buffer.from(value))
  }
  return Buffer.concat(chunks, total)
}

function route(method, pathname) {
  if (method === "GET" && pathname === "/api/health") return ["health", null]
  if (method === "POST" && pathname === "/api/requests") return ["capability_json", pathname]
  if (method === "GET" && pathname === "/api/requests") return ["owner", pathname]
  if (method === "GET" && pathname === "/api/metadata") return ["owner", pathname]
  if (method === "GET" && pathname === "/api/audit") return ["owner", pathname]
  if (method === "GET" && /^\/api\/requests\/[0-9a-f]{32}$/.test(pathname)) {
    return ["owner", pathname]
  }
  if (method === "POST" && /^\/api\/requests\/[0-9a-f]{32}\/decision$/.test(pathname)) {
    return ["owner_json", pathname]
  }
  if (method === "POST" && /^\/api\/requests\/[0-9a-f]{32}\/execute$/.test(pathname)) {
    return ["owner_empty", pathname]
  }
  if (method === "PUT" && /^\/api\/metadata\/[0-9a-f]{64}$/.test(pathname)) {
    return ["owner_json", pathname]
  }
  return null
}

async function callPortal(config, method, pathname, body) {
  const token = readOwnerToken(config.ownerTokenFile)
  const headers = {
    Accept: "application/json",
    "X-KV-Owner-Confirmation": token,
  }
  if (body !== undefined) headers["Content-Type"] = "application/json"
  let response
  try {
    response = await fetch(`${config.portalUrl}${pathname}`, {
      method,
      headers,
      body,
      redirect: "error",
      signal: AbortSignal.timeout(config.timeoutMs),
    })
  } catch {
    fail(502, "portal_unavailable")
  }
  const raw = await readUpstream(response, MAX_UPSTREAM)
  const contentType = (response.headers.get("content-type") || "").toLowerCase()
  if (!contentType.startsWith("application/json")) fail(502, "portal_invalid_response")
  let data
  try {
    data = JSON.parse(raw.toString("utf8"))
  } catch {
    fail(502, "portal_invalid_response")
  }
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    fail(502, "portal_invalid_response")
  }
  let status
  if (response.status === 200 || response.status === 201 || response.status === 404 ||
      response.status === 409 || response.status === 413) {
    status = response.status
  } else if (response.status >= 400 && response.status < 500) {
    status = 403
  } else {
    status = 502
  }
  return { status, data }
}

export function createApprovalProxyServer(options = {}) {
  const config = {
    portalUrl: localPortalUrl(options.approvalPortalUrl ?? DEFAULT_PORTAL_URL),
    ownerTokenFile: ownerTokenFile(options.ownerTokenFile),
    timeoutMs: timeoutValue(options.timeoutMs),
  }

  const server = createServer(async (request, response) => {
    try {
      const port = server.address()?.port
      if (!localHost(request.headers.host, port)) fail(403, "host_denied")
      const origin = request.headers.origin
      if (origin !== undefined && origin !== "null") fail(403, "origin_denied")
      if (request.headers["x-kv-owner-confirmation"] !== undefined) {
        fail(403, "confirmation_header_forbidden")
      }
      if (request.headers["transfer-encoding"] !== undefined) {
        fail(403, "chunked_body_forbidden")
      }
      const pathname = request.url || ""
      if (
        !pathname.startsWith("/api/") ||
        pathname.includes("?") ||
        pathname.includes("#") ||
        pathname.includes("%")
      ) {
        fail(403, "path_denied")
      }
      const matched = route(request.method, pathname)
      if (!matched) fail(405, "method_denied")
      const [kind, upstreamPath] = matched
      if (kind === "health") {
        sendJson(response, 200, { status: "ok" })
        return
      }
      const lengthHeader = request.headers["content-length"]
      let declaredLength = 0
      if (lengthHeader !== undefined) {
        declaredLength = Number(lengthHeader)
        if (!Number.isInteger(declaredLength) || declaredLength < 0) {
          fail(400, "invalid_body")
        }
        if (declaredLength > MAX_BODY) fail(413, "too_large")
      }
      let body
      if (kind === "owner_empty") {
        if (declaredLength !== 0) fail(403, "body_forbidden")
        if (lengthHeader === undefined) {
          const raw = await readLimited(request, 0, 413)
          if (raw.length !== 0) fail(403, "body_forbidden")
        }
      } else if (kind === "owner_json" || kind === "capability_json") {
        if (declaredLength === 0) fail(400, "invalid_body")
        const contentType = (request.headers["content-type"] || "").toLowerCase()
        if (!contentType.startsWith("application/json")) fail(415, "content_type_denied")
        const raw = await readLimited(request, MAX_BODY, 413)
        if (raw.length === 0) fail(400, "invalid_body")
        try {
          const parsed = JSON.parse(raw.toString("utf8"))
          if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
            fail(400, "invalid_body")
          }
        } catch (error) {
          if (error instanceof HttpFailure) throw error
          fail(400, "invalid_body")
        }
        body = raw.toString("utf8")
      }
      let result
      if (kind === "capability_json") {
        let value
        try {
          value = JSON.parse(body)
        } catch {
          fail(400, "invalid_body")
        }
        if (!validRequestArgs(value) || !("label" in value)) fail(400, "invalid_request")
        const { label = "", ...required } = value
        const upstreamBody = JSON.stringify({ ...required, label })
        let upstream
        try {
          upstream = await fetch(`${config.portalUrl}${upstreamPath}`, {
            method: "POST",
            headers: { Accept: "application/json", "Content-Type": "application/json" },
            body: upstreamBody,
            redirect: "error",
            signal: AbortSignal.timeout(config.timeoutMs),
          })
        } catch {
          fail(502, "portal_unavailable")
        }
        const raw = await readUpstream(upstream, MAX_UPSTREAM)
        if (upstream.status !== 201) fail(403, "request_refused")
        const contentType = (upstream.headers.get("content-type") || "").toLowerCase()
        if (!contentType.startsWith("application/json")) fail(502, "portal_invalid_response")
        let data
        try {
          data = JSON.parse(raw.toString("utf8"))
        } catch {
          fail(502, "portal_invalid_response")
        }
        if (
          data === null ||
          typeof data !== "object" ||
          Array.isArray(data) ||
          typeof data.request_id !== "string" ||
          !REQUEST_ID.test(data.request_id) ||
          data.state !== "pending"
        ) {
          fail(502, "portal_invalid_response")
        }
        result = { status: 201, data }
      } else {
        result = await callPortal(config, request.method, upstreamPath, body)
      }
      sendJson(response, result.status, result.data)
    } catch (error) {
      if (error instanceof HttpFailure) {
        sendJson(response, error.status, { status: error.code })
        return
      }
      sendJson(response, 502, { status: "portal_unavailable" })
    }
  })

  server.on("clientError", (_error, socket) => {
    try {
      socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
    } catch {
      socket.destroy()
    }
  })
  return server
}

function validRequestArgs(args) {
  if (args === null || typeof args !== "object" || Array.isArray(args)) return false
  const required = [
    "capability",
    "nonce",
    "subject",
    "task_id",
    "session_id",
    "operation",
    "resource",
    "entry_fingerprint",
    "budget",
    "expires_at",
  ]
  const allowed = new Set([...required, "label"])
  if (required.some((key) => !(key in args))) return false
  if (Object.keys(args).some((key) => !allowed.has(key) || EXTRA_FORBIDDEN.includes(key))) {
    return false
  }
  if (
    typeof args.capability !== "string" ||
    args.capability.length < 16 ||
    args.capability.length > 8192 ||
    typeof args.nonce !== "string" ||
    !NONCE.test(args.nonce)
  ) {
    return false
  }
  for (const key of ["subject", "task_id", "session_id", "resource"]) {
    if (typeof args[key] !== "string" || !IDENTIFIER.test(args[key])) return false
  }
  if (typeof args.operation !== "string" || !OPERATIONS.has(args.operation)) return false
  if (
    typeof args.entry_fingerprint !== "string" ||
    !FINGERPRINT.test(args.entry_fingerprint) ||
    !Number.isInteger(args.budget) ||
    args.budget < 0 ||
    args.budget > 2 ** 31 - 1 ||
    !Number.isInteger(args.expires_at) ||
    args.expires_at < 0 ||
    args.expires_at > 2 ** 53 - 1
  ) {
    return false
  }
  if (args.label !== undefined) {
    if (typeof args.label !== "string" || args.label.length > MAX_LABEL) return false
    if (/[\u0000-\u001f\u007f-\u009f]/.test(args.label)) return false
  }
  return true
}

async function submitApproval(portalUrl, timeoutMs, args) {
  if (!validRequestArgs(args)) fail(400, "invalid_request")
  const body = {
    capability: args.capability,
    nonce: args.nonce,
    subject: args.subject,
    task_id: args.task_id,
    session_id: args.session_id,
    operation: args.operation,
    resource: args.resource,
    entry_fingerprint: args.entry_fingerprint,
    budget: args.budget,
    expires_at: args.expires_at,
    label: args.label ?? "",
  }
  let response
  try {
    response = await fetch(`${portalUrl}/api/requests`, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
    })
  } catch {
    fail(502, "portal_unavailable")
  }
  const raw = await readUpstream(response, 64 * 1024)
  if (response.status !== 201) fail(403, "request_refused")
  let data
  try {
    data = JSON.parse(raw.toString("utf8"))
  } catch {
    fail(502, "portal_invalid_response")
  }
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    fail(502, "portal_invalid_response")
  }
  const fields = [
    "request_id",
    "subject",
    "task_id",
    "session_id",
    "operation",
    "resource",
    "entry_fingerprint",
    "request_digest",
    "budget",
    "risk",
    "expires_at",
    "requested_at",
    "state",
    "label",
  ]
  const output = {}
  for (const field of fields) {
    if (!(field in data)) continue
    output[field] = data[field]
  }
  if (
    typeof output.request_id !== "string" ||
    !REQUEST_ID.test(output.request_id) ||
    output.state !== "pending"
  ) {
    fail(502, "portal_invalid_response")
  }
  return output
}

export function createApprovalTools(options = {}) {
  const portalUrl = localPortalUrl(options.approvalPortalUrl ?? process.env.KV_APPROVAL_PORTAL_URL ?? DEFAULT_PORTAL_URL)
  const timeoutMs = timeoutValue(options.timeoutMs)
  return {
    tool: {
      keepass_approval_request: {
        description:
          "Submit a metadata-only KeePass approval request to the owner review page. Never include passwords, passphrases, private keys, WebDAV credentials, or raw MCP payloads. The subject, task, session, operation, resource, digest, budget, and nonce come from a scoped capability; the owner approves or denies in Magpie.",
        args: {
          type: "object",
          properties: {
            capability: {
              type: "string",
              minLength: 16,
              maxLength: 8192,
              description: "Scoped, short-lived, one-use approval capability.",
            },
            nonce: {
              type: "string",
              pattern: "^[0-9a-f]{32,128}$",
              description: "Single-use server accounting nonce.",
            },
            subject: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,128}$" },
            task_id: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,128}$" },
            session_id: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,128}$" },
            operation: {
              type: "string",
              enum: [...OPERATIONS],
            },
            resource: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,128}$" },
            entry_fingerprint: {
              type: "string",
              pattern: "^[0-9a-f]{64}$",
              description: "Keyed or SHA-256 fingerprint of the protected entry.",
            },
            budget: { type: "integer", minimum: 0, maximum: 2 ** 31 - 1 },
            expires_at: { type: "integer", minimum: 0 },
            label: {
              type: "string",
              maxLength: 80,
              description: "Non-secret display label only.",
            },
          },
          required: [
            "capability",
            "nonce",
            "subject",
            "task_id",
            "session_id",
            "operation",
            "resource",
            "entry_fingerprint",
            "budget",
            "expires_at",
          ],
          additionalProperties: false,
        },
        execute: async (args) => {
          try {
            return await submitApproval(portalUrl, timeoutMs, args)
          } catch {
            throw new Error("approval request refused")
          }
        },
      },
    },
  }
}

export async function runPageService(options = {}) {
  const port = localPort(options.port ?? process.env.PAGESVC_PORT, DEFAULT_PORT)
  const server = createApprovalProxyServer({
    approvalPortalUrl:
      options.approvalPortalUrl ??
      process.env.KV_APPROVAL_PORTAL_URL ??
      DEFAULT_PORTAL_URL,
    ownerTokenFile:
      options.ownerTokenFile ?? process.env.KV_OWNER_TOKEN_FILE ?? "",
    timeoutMs: options.timeoutMs,
  })
  for (;;) {
    try {
      await new Promise((resolve, reject) => {
        const onError = (error) => {
          server.removeListener("listening", onListening)
          reject(error)
        }
        const onListening = () => {
          server.removeListener("error", onError)
          resolve()
        }
        server.once("error", onError)
        server.once("listening", onListening)
        server.listen(port, "127.0.0.1")
      })
      return server
    } catch (error) {
      if (error && error.code === "EADDRINUSE") {
        await new Promise((resolve) => setTimeout(resolve, 200))
        continue
      }
      throw new Error("approval page service unavailable")
    }
  }
}
