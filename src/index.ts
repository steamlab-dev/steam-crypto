import {
  constants,
  createCipheriv,
  createDecipheriv,
  createHmac,
  createPublicKey,
  publicEncrypt,
  randomBytes,
  randomFillSync,
  timingSafeEqual,
} from "node:crypto";
import { crc32 as zlibCrc32 } from "node:zlib";

export interface SessionKey {
  plain: Buffer;
  encrypted: Buffer;
}

const AES_BLOCK_SIZE = 16;
const SESSION_KEY_LENGTH = 32;
const HMAC_KEY_LENGTH = 16;
const HMAC_IV_DIGEST_LENGTH = 13;
const HMAC_IV_RANDOM_LENGTH = 3;
const MIN_ENCRYPTED_LENGTH = AES_BLOCK_SIZE * 2;
const MAX_NONCE_LENGTH = 54;
const HEX_PATTERN = /^[0-9a-fA-F]+$/;

const STEAM_PUBLIC_KEY = createPublicKey(`-----BEGIN PUBLIC KEY-----
MIGdMA0GCSqGSIb3DQEBAQUAA4GLADCBhwKBgQDf7BrWLBBmLBc1OhSwfFkRf53T
2Ct64+AVzRkeRuh7h3SiGEYxqQMUeYKO6UWiSRKpI2hzic9pobFhRr3Bvr/WARvY
gdTckPv+T1JzZsuVcNfFjrocejN1oWI0Rrtgt4Bo+hOneoo3S57G9F1fOpn5nsQ6
6WOiu4gZKODnFMBCiQIBEQ==
-----END PUBLIC KEY-----`);

function assertBytes(value: unknown, name: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`Expected ${name} to be a Buffer or Uint8Array`);
  }
}

function assertSessionKey(key: unknown): asserts key is Uint8Array {
  assertBytes(key, "key");
  if (key.byteLength !== SESSION_KEY_LENGTH) {
    throw new RangeError(`Session key must be ${SESSION_KEY_LENGTH} bytes`);
  }
}

function hexToBase64Url(hex: string, name: string): string {
  if (typeof hex !== "string" || hex.length === 0 || !HEX_PATTERN.test(hex)) {
    throw new TypeError(`Expected ${name} to be a non-empty hexadecimal string`);
  }
  const normalized = hex.length % 2 === 0 ? hex : `0${hex}`;
  return Buffer.from(normalized, "hex").toString("base64url");
}

/**
 * Generates a 16-byte IV: [HMAC-SHA1(Random(3) + Plaintext)[0..13] + Random(3)].
 */
function generateHmacIV(data: Uint8Array, key: Uint8Array): Buffer {
  const iv = Buffer.allocUnsafe(AES_BLOCK_SIZE);
  randomFillSync(iv, HMAC_IV_DIGEST_LENGTH, HMAC_IV_RANDOM_LENGTH);

  const hmac = createHmac("sha1", key.subarray(0, HMAC_KEY_LENGTH));
  hmac.update(iv.subarray(HMAC_IV_DIGEST_LENGTH, AES_BLOCK_SIZE));
  hmac.update(data);
  hmac.digest().copy(iv, 0, 0, HMAC_IV_DIGEST_LENGTH);

  return iv;
}

export default abstract class SteamCrypto {
  /**
   * Generate a 32-byte symmetric sessionkey and encrypt it with Steam's public "System" key.
   * @param nonce - obtained in channelEncryptResponse when encrypting connection to Steam
   */
  static genSessionKey(nonce: Buffer): SessionKey {
    assertBytes(nonce, "nonce");
    if (nonce.byteLength > MAX_NONCE_LENGTH) {
      throw new RangeError(`Nonce must be at most ${MAX_NONCE_LENGTH} bytes`);
    }

    const plain = randomBytes(SESSION_KEY_LENGTH);
    const payload = Buffer.allocUnsafe(SESSION_KEY_LENGTH + nonce.byteLength);
    plain.copy(payload, 0);
    payload.set(nonce, SESSION_KEY_LENGTH);

    try {
      const encrypted = publicEncrypt(STEAM_PUBLIC_KEY, payload);
      return { plain, encrypted };
    } finally {
      payload.fill(0);
    }
  }

  /**
   * Encrypt data to be sent to Steam
   */
  static encrypt(data: Buffer, key: SessionKey["plain"]): Buffer {
    assertBytes(data, "data");
    assertSessionKey(key);

    const iv = generateHmacIV(data, key);
    try {
      const cipherIV = createCipheriv("aes-256-ecb", key, null);
      cipherIV.setAutoPadding(false);
      const encryptedIV = cipherIV.update(iv);
      cipherIV.final();

      const cipherData = createCipheriv("aes-256-cbc", key, iv);
      const encryptedHead = cipherData.update(data);
      const encryptedTail = cipherData.final();

      if (encryptedHead.length === 0) {
        return Buffer.concat([encryptedIV, encryptedTail], AES_BLOCK_SIZE + encryptedTail.length);
      }

      return Buffer.concat(
        [encryptedIV, encryptedHead, encryptedTail],
        AES_BLOCK_SIZE + encryptedHead.length + encryptedTail.length,
      );
    } finally {
      iv.fill(0);
    }
  }

  /**
   * Decrypt data received from Steam
   */
  static decrypt(data: Buffer, key: SessionKey["plain"]): Buffer {
    assertBytes(data, "data");
    assertSessionKey(key);

    if (data.byteLength < MIN_ENCRYPTED_LENGTH || data.byteLength % AES_BLOCK_SIZE !== 0) {
      throw new RangeError(
        `Encrypted data must be at least ${MIN_ENCRYPTED_LENGTH} bytes and a multiple of ${AES_BLOCK_SIZE} bytes`,
      );
    }

    const decipherIV = createDecipheriv("aes-256-ecb", key, null);
    decipherIV.setAutoPadding(false);
    const iv = decipherIV.update(data.subarray(0, AES_BLOCK_SIZE));
    decipherIV.final();

    try {
      const decipherData = createDecipheriv("aes-256-cbc", key, iv);
      decipherData.setAutoPadding(false);
      const padded = decipherData.update(data.subarray(AES_BLOCK_SIZE));
      decipherData.final();

      const lastByte = padded[padded.length - 1]!;
      const inRange = lastByte >= 1 && lastByte <= AES_BLOCK_SIZE;
      const effectivePadLen = inRange ? lastByte : 1;

      const blockStart = padded.length - AES_BLOCK_SIZE;
      let padMismatch = inRange ? 0 : 1;
      for (let i = 0; i < AES_BLOCK_SIZE; i++) {
        const mask = -Number(i >= AES_BLOCK_SIZE - effectivePadLen);
        padMismatch |= (padded[blockStart + i]! ^ effectivePadLen) & mask;
      }

      const plaintext = padded.subarray(0, padded.length - effectivePadLen);
      const expectedHmac = createHmac("sha1", key.subarray(0, HMAC_KEY_LENGTH))
        .update(iv.subarray(HMAC_IV_DIGEST_LENGTH, AES_BLOCK_SIZE))
        .update(plaintext)
        .digest()
        .subarray(0, HMAC_IV_DIGEST_LENGTH);

      const hmacValid = timingSafeEqual(iv.subarray(0, HMAC_IV_DIGEST_LENGTH), expectedHmac);

      if (padMismatch !== 0 || !hmacValid) {
        padded.fill(0);
        throw new Error("Decryption failed: invalid key or corrupted data");
      }

      return plaintext;
    } finally {
      iv.fill(0);
    }
  }

  static crc32(buffer: Buffer): number {
    assertBytes(buffer, "buffer");
    return zlibCrc32(buffer);
  }

  /**
   * Encrypt password with RSA
   */
  static rsaEncrypt(password: string, publicKeyMod: string, publicKeyExp: string): string {
    if (typeof password !== "string") {
      throw new TypeError("Expected password to be a string");
    }

    const publicKey = createPublicKey({
      key: {
        kty: "RSA",
        n: hexToBase64Url(publicKeyMod, "publicKeyMod"),
        e: hexToBase64Url(publicKeyExp, "publicKeyExp"),
      },
      format: "jwk",
    });

    return publicEncrypt(
      {
        key: publicKey,
        padding: constants.RSA_PKCS1_PADDING,
      },
      Buffer.from(password, "utf8"),
    ).toString("base64");
  }
}
