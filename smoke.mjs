import { encryptFile, decryptFile, genPassphrase, encryptDir, decryptDir } from "./lib.mjs";
import { licenseStatus } from "./license.mjs";
import { writeFile, readFile, mkdir, rm, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const t = join(tmpdir(), "vaultcrypt_" + process.pid);
await mkdir(join(t, "d"), { recursive: true });
const f = join(t, "secret.txt"), enc = join(t, "secret.vlt"), dec = join(t, "secret.out");

let fail = 0;
const ok = (c, m) => { console.log((c ? "PASS" : "FAIL") + " — " + m); if (!c) fail++; };

await writeFile(f, "top secret content 🔒");

await encryptFile(f, "hunter2", enc);
await decryptFile(enc, "hunter2", dec);
ok((await readFile(dec, "utf8")) === "top secret content 🔒", "encrypt→decrypt round-trips exactly");

let threw = false;
try { await decryptFile(enc, "wrongpass", join(t, "x")); } catch { threw = true; }
ok(threw, "decrypt with wrong passphrase fails (authenticated)");

const pp = await genPassphrase(24);
ok(/\b(\w{24})\b/.test(pp) || /24 chars/.test(pp), "gen_passphrase returns a passphrase");

// Pro dir round-trip
await writeFile(join(t, "d", "a.txt"), "aaa");
await writeFile(join(t, "d", "b.txt"), "bbb");
await encryptDir(join(t, "d"), "pw");
ok((await readdir(join(t, "d"))).filter(x => x.endsWith(".vlt")).length === 2, "encrypt_dir (Pro) makes 2 .vlt");
await rm(join(t, "d", "a.txt")); await rm(join(t, "d", "b.txt"));
await decryptDir(join(t, "d"), "pw");
ok((await readFile(join(t, "d", "a.txt"), "utf8")) === "aaa", "decrypt_dir (Pro) restores content");

// license rail
const b64url = x => Buffer.from(x).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
async function sign(p) {
  const priv = JSON.parse(await readFile("./license_private_key.json", "utf8"));
  const k = await crypto.subtle.importKey("jwk", priv, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const data = new TextEncoder().encode(JSON.stringify(p));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k, data);
  return b64url(data) + "." + b64url(new Uint8Array(sig));
}
delete process.env.VAULTCRYPT_LICENSE;
ok((await licenseStatus()).pro === false, "license: pro=false without env");
process.env.VAULTCRYPT_LICENSE = await sign({ email: "t@t.io", plan: "pro", iat: Math.floor(Date.now() / 1000) });
ok((await licenseStatus()).pro === true, "license: pro=true with valid key");

await rm(t, { recursive: true, force: true });
console.log(fail ? `\n${fail} FAILED` : "\nALL PASS");
process.exit(fail ? 1 : 0);
