/**
 * SecureVault browser crypto — mirrors securevault/crypto.py byte-for-byte.
 *
 * Uses only WebCrypto primitives (no third-party code).
 *   PBKDF2-SHA256 -> HKDF-SHA256 -> P-256 ECDH -> AES-256-GCM
 */

export const MAGIC = new Uint8Array([0x53, 0x56, 0x4c, 0x54, 0x31]); // "SVLT1"
export const CHUNK_SIZE = 1024 * 1024;
export const DEFAULT_ITERATIONS = 600_000;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const AAD_IDENTITY = "securevault-identity";
const AAD_DEK = "securevault-dek";
const AAD_META = "securevault-metadata";
const INFO_KEK = "securevault-kek";
const INFO_VERIFIER = "securevault-verifier";
const INFO_WRAP = "securevault-dek-wrap";

/* ------------------------------------------------------------------ */
/* Byte helpers                                                        */
/* ------------------------------------------------------------------ */
export function encodeText(value) {
  return encoder.encode(value);
}

export function decodeText(bytes) {
  return decoder.decode(bytes);
}

export function randomBytes(size) {
  const out = new Uint8Array(size);
  crypto.getRandomValues(out);
  return out;
}

export function randomHex(size = 16) {
  return toHex(randomBytes(size));
}

export function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function toB64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function fromB64(text) {
  const binary = atob(String(text).replace(/\s+/g, ""));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

export function concatBytes(...parts) {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function u16(value) {
  return new Uint8Array([(value >>> 8) & 0xff, value & 0xff]);
}

export function u32(value) {
  return new Uint8Array([
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ]);
}

function readU32(bytes, offset) {
  return (
    ((bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3]) >>>
    0
  );
}

/* ------------------------------------------------------------------ */
/* KDF                                                                 */
/* ------------------------------------------------------------------ */
export async function deriveMaster(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
    key,
    256
  );
  return new Uint8Array(bits);
}

async function hkdf(ikm, salt, info, bits = 256) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const derived = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: encoder.encode(info) },
    key,
    bits
  );
  return new Uint8Array(derived);
}

async function importAesKey(raw) {
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function deriveKek(master) {
  const raw = await hkdf(master, new Uint8Array(0), INFO_KEK);
  return importAesKey(raw);
}

export async function deriveVerifier(master) {
  return hkdf(master, new Uint8Array(0), INFO_VERIFIER);
}

export async function makeProof(verifier, nonce) {
  const key = await crypto.subtle.importKey(
    "raw",
    verifier,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(nonce));
  return toHex(new Uint8Array(signature));
}

/* ------------------------------------------------------------------ */
/* Identity keys (P-256 ECDH)                                          */
/* ------------------------------------------------------------------ */
export async function generateIdentity() {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const privateDer = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const publicKeyDer = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  return { privateKey: pair.privateKey, publicKey: pair.publicKey, privateDer, publicKeyDer };
}

export async function importPrivateKey(der) {
  return crypto.subtle.importKey(
    "pkcs8",
    der,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"]
  );
}

export async function importPublicKey(der) {
  return crypto.subtle.importKey(
    "spki",
    der,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
}

export async function wrapPrivateKey(privateDer, kek) {
  const nonce = randomBytes(12);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: encoder.encode(AAD_IDENTITY),
        tagLength: 128,
      },
      kek,
      privateDer
    )
  );
  return concatBytes(nonce, ciphertext);
}

export async function unwrapPrivateKey(blob, kek) {
  const nonce = blob.slice(0, 12);
  const ciphertext = blob.slice(12);
  const privateDer = new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: encoder.encode(AAD_IDENTITY),
        tagLength: 128,
      },
      kek,
      ciphertext
    )
  );
  return { privateKey: await importPrivateKey(privateDer), privateDer };
}

/* ------------------------------------------------------------------ */
/* DEK wrapping (ECIES)                                                */
/* ------------------------------------------------------------------ */
async function wrapKeyFromShared(shared, ephemeralPublic) {
  const raw = await hkdf(shared, ephemeralPublic, INFO_WRAP);
  return importAesKey(raw);
}

export async function wrapDek(dek, recipientPublicDer) {
  const recipient = await importPublicKey(recipientPublicDer);
  const ephemeral = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: recipient },
      ephemeral.privateKey,
      256
    )
  );
  const ephemeralPublic = new Uint8Array(
    await crypto.subtle.exportKey("spki", ephemeral.publicKey)
  );
  const wrapKey = await wrapKeyFromShared(shared, ephemeralPublic);
  const nonce = randomBytes(12);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: encoder.encode(AAD_DEK),
        tagLength: 128,
      },
      wrapKey,
      dek
    )
  );
  return concatBytes(u16(ephemeralPublic.length), ephemeralPublic, nonce, ciphertext);
}

export async function unwrapDek(wrapped, privateKey) {
  const ephemeralLength = (wrapped[0] << 8) | wrapped[1];
  const end = 2 + ephemeralLength;
  const ephemeralPublic = wrapped.slice(2, end);
  const nonce = wrapped.slice(end, end + 12);
  const ciphertext = wrapped.slice(end + 12);
  const ephemeralKey = await importPublicKey(ephemeralPublic);
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: ephemeralKey },
      privateKey,
      256
    )
  );
  const wrapKey = await wrapKeyFromShared(shared, ephemeralPublic);
  const dek = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: encoder.encode(AAD_DEK),
      tagLength: 128,
    },
    wrapKey,
    ciphertext
  );
  return new Uint8Array(dek);
}

/* ------------------------------------------------------------------ */
/* Chunked file encryption                                             */
/* ------------------------------------------------------------------ */
function chunkAad(fileId, index, total) {
  return concatBytes(encoder.encode(`${fileId}|`), u32(index), u32(total));
}

export async function encryptFile(data, dek, fileId) {
  const key = await importAesKey(dek);
  const total = Math.max(1, Math.ceil(data.length / CHUNK_SIZE));
  const parts = [MAGIC, u32(total)];
  for (let index = 0; index < total; index += 1) {
    const chunk = data.slice(index * CHUNK_SIZE, (index + 1) * CHUNK_SIZE);
    const nonce = randomBytes(12);
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          additionalData: chunkAad(fileId, index, total),
          tagLength: 128,
        },
        key,
        chunk
      )
    );
    parts.push(u32(ciphertext.length), nonce, ciphertext);
  }
  return concatBytes(...parts);
}

export async function decryptFile(blob, dek, fileId) {
  for (let i = 0; i < MAGIC.length; i += 1) {
    if (blob[i] !== MAGIC[i]) throw new Error("not a SecureVault file");
  }
  const total = readU32(blob, 5);
  if (total === 0) throw new Error("invalid chunk count");
  const key = await importAesKey(dek);
  let offset = 9;
  const parts = [];
  for (let index = 0; index < total; index += 1) {
    const length = readU32(blob, offset);
    offset += 4;
    const nonce = blob.slice(offset, offset + 12);
    offset += 12;
    const ciphertext = blob.slice(offset, offset + length);
    offset += length;
    try {
      const plain = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          additionalData: chunkAad(fileId, index, total),
          tagLength: 128,
        },
        key,
        ciphertext
      );
      parts.push(new Uint8Array(plain));
    } catch {
      throw new Error("file failed integrity check");
    }
  }
  if (offset !== blob.length) throw new Error("unexpected trailing data");
  return concatBytes(...parts);
}

/* ------------------------------------------------------------------ */
/* Public share links (random key sealed into the URL fragment)         */
/* ------------------------------------------------------------------ */
export function linkAad(fileId) {
  return encoder.encode(`securevault-link|${fileId}`);
}

export async function sealWithKey(data, keyBytes, aadBytes) {
  const key = await importAesKey(keyBytes);
  const nonce = randomBytes(12);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aadBytes, tagLength: 128 },
      key,
      data
    )
  );
  return concatBytes(nonce, ciphertext);
}

export async function openWithKey(blob, keyBytes, aadBytes) {
  const key = await importAesKey(keyBytes);
  const nonce = blob.slice(0, 12);
  const ciphertext = blob.slice(12);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aadBytes, tagLength: 128 },
    key,
    ciphertext
  );
  return new Uint8Array(plain);
}

export function toB64Url(bytes) {
  return toB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64Url(text) {
  let value = String(text).replace(/-/g, "+").replace(/_/g, "/");
  value += "=".repeat((4 - (value.length % 4)) % 4);
  return fromB64(value);
}

/* ------------------------------------------------------------------ */
/* Metadata                                                            */
/* ------------------------------------------------------------------ */
export async function encryptMetadata(metadata, dek) {
  const key = await importAesKey(dek);
  const nonce = randomBytes(12);
  const raw = encoder.encode(JSON.stringify(metadata));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: encoder.encode(AAD_META),
        tagLength: 128,
      },
      key,
      raw
    )
  );
  return concatBytes(nonce, ciphertext);
}

export async function decryptMetadata(blob, dek) {
  const key = await importAesKey(dek);
  const nonce = blob.slice(0, 12);
  const ciphertext = blob.slice(12);
  const raw = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: encoder.encode(AAD_META),
      tagLength: 128,
    },
    key,
    ciphertext
  );
  return JSON.parse(decoder.decode(raw));
}

/* ------------------------------------------------------------------ */
/* Small AES-GCM helpers for the live landing-page demo                 */
/* ------------------------------------------------------------------ */
export async function aesGcmEncrypt(data, keyBytes, aad = "") {
  const key = await importAesKey(keyBytes);
  const nonce = randomBytes(12);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: encoder.encode(aad), tagLength: 128 },
      key,
      data
    )
  );
  return concatBytes(nonce, ciphertext);
}

export async function aesGcmDecrypt(blob, keyBytes, aad = "") {
  const key = await importAesKey(keyBytes);
  const nonce = blob.slice(0, 12);
  const ciphertext = blob.slice(12);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: encoder.encode(aad), tagLength: 128 },
    key,
    ciphertext
  );
  return new Uint8Array(plain);
}
