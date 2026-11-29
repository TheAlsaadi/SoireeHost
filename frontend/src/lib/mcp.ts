// Connecting an AI app (ADR-0011 section 7). SoiréeHost never edits another
// program's configuration: Settings shows this text for the user to copy.

/** Where setup installs SoiréeHost. */
export const installedExe = String.raw`C:\Program Files\SoireeHost\soireehost.exe`;

/** The MCP settings an AI app needs: the installed program and the mcp role. */
export function mcpSnippet(): string {
  return JSON.stringify({ mcpServers: { soireehost: { command: installedExe, args: ["mcp"] } } }, null, 2);
}
