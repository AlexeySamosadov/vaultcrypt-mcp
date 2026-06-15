#!/usr/bin/env node
/**
 * VaultCrypt MCP — local file encryption for AI agents (Claude, ChatGPT Apps, any MCP host).
 * Encryption happens on the local machine with AES-256-GCM; keys/files never leave it.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { encryptFile, decryptFile, genPassphrase, encryptDir, decryptDir } from "./lib.mjs";
import { licenseStatus, upgradeMessage } from "./license.mjs";

const server = new McpServer({ name: "vaultcrypt-mcp", version: "0.2.0" });
const text = t => ({ content: [{ type: "text", text: t }] });
const wrap = fn => async (args) => {
  try { return text(await fn(args)); }
  catch (e) { return { isError: true, content: [{ type: "text", text: "Error: " + e.message }] }; }
};
const pro = fn => async (args) => {
  const st = await licenseStatus();
  if (!st.pro) return text(upgradeMessage(st.reason));
  try { return text(await fn(args)); }
  catch (e) { return { isError: true, content: [{ type: "text", text: "Error: " + e.message }] }; }
};

server.registerTool("encrypt_file", {
  title: "Encrypt a file",
  description: "Encrypt a local file with a passphrase (AES-256-GCM, scrypt KDF).",
  inputSchema: {
    input: z.string().describe("Absolute path to the file to encrypt"),
    passphrase: z.string().describe("Passphrase (keep it safe — needed to decrypt)"),
    output: z.string().describe("Absolute path to write the encrypted .vlt file")
  }
}, wrap(({ input, passphrase, output }) => encryptFile(input, passphrase, output)));

server.registerTool("decrypt_file", {
  title: "Decrypt a file",
  description: "Decrypt a VaultCrypt (.vlt) file with its passphrase.",
  inputSchema: {
    input: z.string().describe("Absolute path to the encrypted .vlt file"),
    passphrase: z.string().describe("The passphrase used to encrypt it"),
    output: z.string().describe("Absolute path to write the decrypted file")
  }
}, wrap(({ input, passphrase, output }) => decryptFile(input, passphrase, output)));

server.registerTool("gen_passphrase", {
  title: "Generate a passphrase",
  description: "Generate a strong random passphrase for encryption.",
  inputSchema: { length: z.number().int().min(16).optional().describe("Length in characters (default 32)") }
}, wrap(({ length }) => genPassphrase(length)));

/* ---- Pro tools (one-time 9 USDC license; see README) ---- */

server.registerTool("encrypt_dir", {
  title: "Encrypt a folder (Pro)",
  description: "Pro: encrypt every file under a directory (recursively) to .vlt with one passphrase.",
  inputSchema: {
    dir: z.string().describe("Absolute path to the directory"),
    passphrase: z.string().describe("Passphrase")
  }
}, pro(({ dir, passphrase }) => encryptDir(dir, passphrase)));

server.registerTool("decrypt_dir", {
  title: "Decrypt a folder (Pro)",
  description: "Pro: decrypt every .vlt file under a directory (recursively) with one passphrase.",
  inputSchema: {
    dir: z.string().describe("Absolute path to the directory"),
    passphrase: z.string().describe("Passphrase")
  }
}, pro(({ dir, passphrase }) => decryptDir(dir, passphrase)));

await server.connect(new StdioServerTransport());
