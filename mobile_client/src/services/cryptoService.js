import forge from 'node-forge';
import * as Crypto from 'expo-crypto';
import PUBLIC_KEY_PEM from '../config/publicKey';

/**
 * Creates an RSA-OAEP (SHA-256 / MGF1-SHA-256) encrypted unlock payload.
 *
 * Matches Python's:
 *   padding.OAEP(
 *     mgf=padding.MGF1(algorithm=hashes.SHA256()),
 *     algorithm=hashes.SHA256(),
 *     label=None,
 *   )
 *
 * @returns {Promise<string>} Base64-encoded ciphertext (344 chars for a 2048-bit key).
 */
export async function createEncryptedUnlockPayload() {
  // ── 1. Build the plain-text payload ───────────────────────────────────────
  const nonce = Crypto.randomUUID();
  const payload = {
    command: 'unlock_pc',
    timestamp: Math.floor(Date.now() / 1000),
    nonce,
  };
  const plaintext = JSON.stringify(payload);

  // ── 2. Load public key and encrypt with RSA-OAEP SHA-256 / MGF1-SHA-256 ──
  const publicKey = forge.pki.publicKeyFromPem(PUBLIC_KEY_PEM);
  const cipherBytes = publicKey.encrypt(plaintext, 'RSA-OAEP', {
    md: forge.md.sha256.create(),       // main OAEP hash → SHA-256
    mgf1: {
      md: forge.md.sha256.create(),     // MGF1 hash → SHA-256
    },
  });

  // ── 3. Base64-encode and return ────────────────────────────────────────────
  const base64Token = forge.util.encode64(cipherBytes);
  return base64Token;
}
