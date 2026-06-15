# VaultCrypt MCP 🔒

**Local file encryption for AI agents.** An [MCP](https://modelcontextprotocol.io) server that lets Claude, ChatGPT Apps, or any MCP host encrypt and decrypt files **on the user's own machine** with AES-256-GCM — passphrases and files never leave it.

Part of the VaultPDF / VaultImage / VaultData / VaultText / VaultArchive / VaultHash / VaultJSON / VaultQR / VaultMD / VaultCrypt family of privacy-first agent tools.

## Tools

**Free:**
| tool | what it does |
|---|---|
| `encrypt_file` | encrypt a file with a passphrase (AES-256-GCM, scrypt KDF) |
| `decrypt_file` | decrypt a `.vlt` file with its passphrase |
| `gen_passphrase` | generate a strong random passphrase |

**Pro (one-time license):**
| tool | what it does |
|---|---|
| `encrypt_dir` | encrypt every file under a folder with one passphrase |
| `decrypt_dir` | decrypt every `.vlt` under a folder |

Authenticated encryption (AES-256-GCM) — tampering or a wrong passphrase fails safely. Zero external dependencies (Node `crypto`). Nothing leaves the machine.

## Run
```bash
npx github:AlexeySamosadov/vaultcrypt-mcp
```

## Use in Claude Desktop
```json
{ "mcpServers": { "vaultcrypt": { "command": "npx", "args": ["github:AlexeySamosadov/vaultcrypt-mcp"] } } }
```

## Pro license — one-time crypto, no subscription
Free tools work forever. To unlock Pro tools:
1. Send **9 USDC on Base** to `0xe339997037C7e1C81829fA3e110d3e82B4bDd48E`
2. [Open an issue](https://github.com/AlexeySamosadov/vaultcrypt-mcp/issues/new) with your **tx hash** + **email**.
3. A bot verifies the payment on-chain and replies with your **license key**.
4. Set `VAULTCRYPT_LICENSE` in your MCP config env and restart.

Offline ECDSA-signed token — verified locally, never phoned home. MIT licensed.
