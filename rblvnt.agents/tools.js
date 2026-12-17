// Each module will export a function that registers its tools on an MCP server.
const installers = Object.freeze([])

export function registerTools(server) {
  for (const install of installers) install(server)
}
