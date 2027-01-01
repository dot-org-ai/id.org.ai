/** A hosted MCP client that identifies itself with a Client ID Metadata Document. */
export const CIMD_CLIENT = {
  client_id: 'https://mcp-client.example.com/oauth/client.json',
  client_name: 'Example hosted MCP client',
  redirect_uris: ['https://mcp-client.example.com/oauth/callback'],
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'],
  token_endpoint_auth_method: 'none',
}
