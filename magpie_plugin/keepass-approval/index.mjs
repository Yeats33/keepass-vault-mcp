import { createApprovalTools, runPageService } from "./lib/proxy.mjs"

export async function Tools(_input, options = {}) {
  return createApprovalTools(options)
}

export async function PageService(_input, options = {}) {
  await runPageService(options)
  return {}
}
