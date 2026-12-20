// sesamcp/mcp: the MCP endpoint (route.ts) over the app's tools (tools.ts), and the person's connections, the clients they allowed
// (connections.ts). Wiring only: an app passes its own tools.
export { clientName, connected, endConnectionsBefore, connections, revokeConnection, type AnyAuth, type Connection, type Outcome } from "./connections.js";
export { ACCESS_TOKEN_SECONDS, DISABLED_PATHS, dropUnreadableKeys, oauthPlugins, type OAuthServerOptions } from "./oauth.js";
export { authenticate, mcpAs, mcpRoute, whoFor, whoOf, type McpContext } from "./route.js";
export { defineTool, refuse, type Guided, type Refused, type Tool, type Who } from "./tools.js";
export { apiTokenClaims, authenticateApi } from "./api.js";
