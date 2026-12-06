import { describe, expect, it } from "vitest";
import { installedExe, mcpSnippet } from "./mcp";

describe("mcpSnippet", () => {
  it("starts the installed program with the mcp role and nothing else", () => {
    const s = JSON.parse(mcpSnippet()) as { mcpServers: Record<string, { command: string; args: string[] } | undefined> };
    expect(Object.keys(s.mcpServers)).toEqual(["soireehost"]);
    const entry = s.mcpServers.soireehost;
    expect(entry?.command).toBe(installedExe);
    expect(installedExe).toBe("C:\\Program Files\\SoireeHost\\soireehost.exe");
    expect(entry?.args).toEqual(["mcp"]);
    expect(Object.keys(entry ?? {})).toEqual(["command", "args"]);
  });
});
