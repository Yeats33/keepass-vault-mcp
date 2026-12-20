(async () => {
  await magpie.ready
  const service = (magpie.service || "http://127.0.0.1:18767").replace(/\/$/, "")
  const status = document.getElementById("status")
  const requests = document.getElementById("requests")
  const metadata = document.getElementById("metadata")
  const audit = document.getElementById("audit")

  const show = (text, error = false) => {
    status.textContent = text
    status.className = error ? "error" : ""
  }

  const api = async (method, path, body) => {
    const response = await fetch(service + path, {
      method,
      headers: body === undefined
        ? { Accept: "application/json" }
        : { Accept: "application/json", "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "omit",
      redirect: "error",
    })
    const data = await response.json()
    if (!response.ok) {
      const code = typeof data.status === "string" ? data.status : "denied"
      throw new Error(`请求被拒绝（${code}）`)
    }
    return data
  }

  const line = (parent, label, value) => {
    const row = document.createElement("div")
    row.className = "field"
    const name = document.createElement("span")
    name.className = "key"
    name.textContent = label
    const content = document.createElement("code")
    content.textContent = String(value)
    row.append(name, content)
    parent.append(row)
  }

  const confirmDecision = (request, decision) => {
    const verb = {
      approve: "批准",
      deny: "拒绝",
      revoke: "撤销",
    }[decision]
    const high = request.risk === "high" ? "高风险操作。" : "中风险操作。"
    return window.confirm(
      `${verb}此申请？\n\n${high}\n` +
      `请求摘要：${request.request_digest}\n` +
      `目标条目指纹：${request.entry_fingerprint}\n` +
      `操作：${request.operation}\n` +
      `过期时间：${new Date(request.expires_at * 1000).toISOString()}\n` +
      `预算：${request.budget}\n` +
      `资源：${request.resource}\n\n` +
      "批准本身不显示密码。执行前还会检查服务端确认与状态。"
    )
  }

  const act = async (request, action) => {
    const decision = action === "execute" ? "" : action
    if (decision && !confirmDecision(request, decision)) return
    if (action === "execute" && !window.confirm(
      `执行已批准申请 ${request.request_id}？\n\n` +
      `操作：${request.operation}\n目标指纹：${request.entry_fingerprint}\n` +
      `预算：${request.budget}\n过期时间：${new Date(request.expires_at * 1000).toISOString()}\n\n` +
      "页面不会显示密码；服务端执行器必须再次核对授权与确认。"
    )) return
    try {
      if (action === "execute") {
        await api("POST", `/api/requests/${request.request_id}/execute`)
      } else {
        await api("POST", `/api/requests/${request.request_id}/decision`, { decision })
      }
      show("操作已提交。")
      await load()
    } catch (error) {
      show(error instanceof Error ? error.message : "请求被拒绝", true)
    }
  }

  const renderRequest = (request) => {
    const card = document.createElement("article")
    card.className = `card risk-${request.risk}`
    const title = document.createElement("h3")
    title.textContent = `${request.label || "未命名申请"} · ${request.operation}`
    card.append(title)
    line(card, "状态", request.state)
    line(card, "风险级别", request.risk)
    line(card, "请求编号", request.request_id)
    line(card, "请求摘要", request.request_digest)
    line(card, "目标条目指纹", request.entry_fingerprint)
    line(card, "操作", request.operation)
    line(card, "资源", request.resource)
    line(card, "预算", request.budget)
    line(card, "过期时间（UTC）", new Date(request.expires_at * 1000).toISOString())
    line(card, "主体 / 任务 / 会话", `${request.subject} / ${request.task_id} / ${request.session_id}`)
    const warning = document.createElement("p")
    warning.className = "warning"
    warning.textContent = request.risk === "high"
      ? "高风险：请核对摘要、目标指纹、过期时间与预算后再批准。"
      : "请核对摘要、目标指纹、过期时间与预算后再批准。"
    card.append(warning)
    const actions = document.createElement("div")
    actions.className = "actions"
    const add = (label, action, disabled = false) => {
      const button = document.createElement("button")
      button.type = "button"
      button.textContent = label
      button.disabled = disabled
      button.addEventListener("click", () => act(request, action))
      actions.append(button)
    }
    if (request.state === "pending") {
      add("批准", "approve")
      add("拒绝", "deny")
    }
    if (request.state === "pending" || request.state === "approved") {
      add("撤销", "revoke")
    }
    if (request.state === "approved") {
      add("执行", "execute")
    }
    card.append(actions)
    return card
  }

  const renderMetadata = (entries) => {
    metadata.replaceChildren()
    if (!entries.length) {
      const empty = document.createElement("p")
      empty.textContent = "暂无元数据。"
      metadata.append(empty)
      return
    }
    for (const entry of entries) {
      const row = document.createElement("article")
      row.className = "card"
      line(row, "目标条目指纹", entry.entry_fingerprint)
      line(row, "显示标签", entry.label)
      line(row, "标签", entry.tags.join(", ") || "（无）")
      metadata.append(row)
    }
  }

  const renderAudit = (entries) => {
    audit.replaceChildren()
    const list = document.createElement("ol")
    for (const entry of entries) {
      const item = document.createElement("li")
      item.textContent = `${new Date(entry.ts * 1000).toISOString()} · ${entry.event} · ` +
        `${entry.operation || "-"} · ${entry.entry_fingerprint || "-"} · ${entry.request_id || "-"}`
      list.append(item)
    }
    audit.append(list)
  }

  async function load() {
    try {
      const [requestData, metadataData, auditData] = await Promise.all([
        api("GET", "/api/requests"),
        api("GET", "/api/metadata"),
        api("GET", "/api/audit"),
      ])
      requests.replaceChildren()
      if (!requestData.requests.length) {
        const empty = document.createElement("p")
        empty.textContent = "暂无申请。"
        requests.append(empty)
      } else {
        for (const request of requestData.requests) requests.append(renderRequest(request))
      }
      renderMetadata(metadataData.metadata)
      renderAudit(auditData.audit)
      show("已刷新。")
    } catch (error) {
      show(error instanceof Error ? error.message : "无法读取审批状态", true)
    }
  }

  document.getElementById("refresh").addEventListener("click", load)
  document.getElementById("metadata-form").addEventListener("submit", async (event) => {
    event.preventDefault()
    const fingerprint = document.getElementById("metadata-fingerprint").value
    const label = document.getElementById("metadata-label").value
    const rawTags = document.getElementById("metadata-tags").value
    const tags = [...new Set(rawTags.split(",").map((tag) => tag.trim()).filter(Boolean))]
    if (!window.confirm(
      `保存条目元数据？\n\n目标指纹：${fingerprint}\n显示标签：${label}\n标签：${tags.join(", ") || "（无）"}\n\n` +
      "只修改非秘密展示元数据。"
    )) return
    try {
      await api("PUT", `/api/metadata/${fingerprint}`, { label, tags })
      show("元数据已保存。")
      await load()
    } catch (error) {
      show(error instanceof Error ? error.message : "请求被拒绝", true)
    }
  })

  await load()
})()
