import { readFile, writeFile, readdir } from "node:fs/promises";
import { join, relative } from "node:path";
import { scryptSync, randomBytes, createCipheriv, createDecipheriv } from "node:crypto";

const MAGIC = Buffer.from("VLT1");
const deriveKey = (pass, salt) => scryptSync(String(pass), salt, 32);

export async function encryptFile(input, passphrase, output) {
  if (!passphrase) throw new Error("passphrase is required");
  const data = await readFile(input);
  const salt = randomBytes(16), iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", deriveKey(passphrase, salt), iv);
  const enc = Buffer.concat([cipher.update(data), cipher.final()]);
  await writeFile(output, Buffer.concat([MAGIC, salt, iv, cipher.getAuthTag(), enc]));
  return `Encrypted ${data.length} bytes (AES-256-GCM) → ${output}`;
}

export async function decryptFile(input, passphrase, output) {
  const buf = await readFile(input);
  if (!buf.subarray(0, 4).equals(MAGIC)) throw new Error("not a VaultCrypt file (bad magic)");
  const salt = buf.subarray(4, 20), iv = buf.subarray(20, 32), tag = buf.subarray(32, 48), enc = buf.subarray(48);
  const decipher = createDecipheriv("aes-256-gcm", deriveKey(passphrase, salt), iv);
  decipher.setAuthTag(tag);
  let dec;
  try { dec = Buffer.concat([decipher.update(enc), decipher.final()]); }
  catch { throw new Error("decryption failed (wrong passphrase or corrupted file)"); }
  await writeFile(output, dec);
  return `Decrypted → ${output} (${dec.length} bytes)`;
}

export async function genPassphrase(length) {
  const n = length && length >= 16 ? length : 32;
  const pass = randomBytes(n).toString("base64").replace(/[+/=]/g, "").slice(0, n);
  return `Generated passphrase (${pass.length} chars):\n${pass}\n\nStore it safely — without it, encrypted files cannot be recovered.`;
}

/* ---- Pro tools (require a valid VAULTCRYPT_LICENSE) ---- */

async function walk(dir) {
  const out = [];
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...await walk(p));
    else if (e.isFile()) out.push(p);
  }
  return out;
}

export async function encryptDir(dir, passphrase) {
  const files = (await walk(dir)).filter(f => !f.endsWith(".vlt"));
  for (const f of files) await encryptFile(f, passphrase, f + ".vlt");
  return `Encrypted ${files.length} file(s) under ${dir} → *.vlt`;
}

export async function decryptDir(dir, passphrase) {
  const files = (await walk(dir)).filter(f => f.endsWith(".vlt"));
  for (const f of files) await decryptFile(f, passphrase, f.replace(/\.vlt$/, ""));
  return `Decrypted ${files.length} .vlt file(s) under ${dir}`;
}
