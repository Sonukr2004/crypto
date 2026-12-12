/**
 * Node-side interop harness. Uses the exact same web/crypto.mjs the browser
 * loads, so passing this proves the browser protocol matches Python.
 *
 *   node scripts/interop.mjs export <out.json>
 *   node scripts/interop.mjs verify <in.json>
 */
import fs from "node:fs";
import * as SV from "../securevault/web/crypto.mjs";

const mode = process.argv[2];
const path = process.argv[3];

if (mode === "export") {
  const password = "interop-password";
  const iterations = 1200;
  const salt = SV.randomBytes(16);
  const master = await SV.deriveMaster(password, salt, iterations);
  const verifier = await SV.deriveVerifier(master);
  const kek = await SV.deriveKek(master);
  const identity = await SV.generateIdentity();
  const wrappedPrivate = await SV.wrapPrivateKey(identity.privateDer, kek);

  const fileId = SV.randomHex(16);
  const dek = SV.randomBytes(32);
  const plaintext = SV.encodeText("cross-language secure vault payload ✓");
  const blob = await SV.encryptFile(plaintext, dek, fileId);
  const wrappedDek = await SV.wrapDek(dek, identity.publicKeyDer);
  const metadata = { name: "interop.txt", size: plaintext.length, mime: "text/plain" };
  const emeta = await SV.encryptMetadata(metadata, dek);

  const out = {
    password,
    iterations,
    salt: SV.toB64(salt),
    verifier: SV.toB64(verifier),
    publicKey: SV.toB64(identity.publicKeyDer),
    wrappedPrivate: SV.toB64(wrappedPrivate),
    fileId,
    blob: SV.toB64(blob),
    wrappedDek: SV.toB64(wrappedDek),
    emeta: SV.toB64(emeta),
    plaintext: SV.toB64(plaintext),
    name: metadata.name,
  };
  fs.writeFileSync(path, JSON.stringify(out));
  console.log("exported");
} else if (mode === "verify") {
  const data = JSON.parse(fs.readFileSync(path, "utf8"));
  const master = await SV.deriveMaster(
    data.password,
    SV.fromB64(data.salt),
    data.iterations
  );
  const kek = await SV.deriveKek(master);
  const identity = await SV.unwrapPrivateKey(SV.fromB64(data.wrappedPrivate), kek);
  const dek = await SV.unwrapDek(SV.fromB64(data.wrappedDek), identity.privateKey);
  const plain = await SV.decryptFile(SV.fromB64(data.blob), dek, data.fileId);
  const metadata = await SV.decryptMetadata(SV.fromB64(data.emeta), dek);

  if (SV.toHex(plain) !== SV.toHex(SV.fromB64(data.plaintext))) {
    throw new Error("plaintext mismatch");
  }
  if (metadata.name !== data.name) throw new Error("metadata mismatch");
  const proof = await SV.makeProof(SV.fromB64(data.verifier), "verify-nonce");
  if (proof !== data.expectedProof) throw new Error("proof mismatch");
  console.log("verified");
} else {
  throw new Error("usage: interop.mjs export|verify <file>");
}
