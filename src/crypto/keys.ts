import { KeyPair } from '../types/identity.js';
import * as crypto from 'crypto';

export class KeyManager {
  private static algorithm = 'rsa';
  private static hash = 'sha256';
  private static publicKeyEncoding = {
    format: 'pem',
    type: 'spki',
    encoding: 'utf8',
  };
  private static privateKeyEncoding = {
    format: 'pem',
    type: 'pkcs8',
    encoding: 'utf8',
  };

  static generateKeyPair(bits: number = 2048): KeyPair {
    try {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: bits,
        publicKeyEncoding: this.publicKeyEncoding,
        privateKeyEncoding: this.privateKeyEncoding,
      });
      return { publicKey, privateKey };
    } catch (error) {
      throw new CryptoKeyGenerationError(
        `Failed to generate RSA key pair: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  }

  static generateEd25519KeyPair(): KeyPair {
    try {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519', {
        publicKeyEncoding: { format: 'pem', type: 'spki', encoding: 'utf8' },
        privateKeyEncoding: { format: 'pem', type: 'pkcs8', encoding: 'utf8' },
      });
      return { publicKey, privateKey };
    } catch (error) {
      try {
        const seed = crypto.randomBytes(32);
        const key = crypto.createSecretKey(seed);
        const publicKey = crypto.createPublicKey(key).export({ format: 'pem', type: 'spki' });
        const privateKey = key.export({ format: 'pem', type: 'pkcs8' });
        return { publicKey, privateKey };
      } catch (fallbackError) {
        throw new CryptoKeyGenerationError(
          `Failed to generate Ed25519 key pair: ${fallbackError instanceof Error ? fallbackError.message : String(fallbackError)}`
        );
      }
    }
  }

  static sign(data: string, privateKey: string): string {
    try {
      const sign = crypto.createSign(this.hash);
      sign.update(data, 'utf8');
      sign.end();
      return sign.sign(privateKey, 'base64');
    } catch (error) {
      throw new SigningError(
        `Failed to sign data: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  }

  static verify(data: string, signature: string, publicKey: string): boolean {
    try {
      const verify = crypto.createVerify(this.hash);
      verify.update(data, 'utf8');
      verify.end();
      return verify.verify(publicKey, signature, 'base64');
    } catch (error) {
      throw new VerificationError(
        `Failed to verify signature: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  }

  static hashData(data: string): string {
    return crypto.createHash('sha256').update(data, 'utf8').digest('hex');
  }

  static generateRandomId(): string {
    const bytes = crypto.randomBytes(16);
    return [
      bytes.subarray(0, 4).toString('hex'),
      bytes.subarray(4, 6).toString('hex'),
      bytes.subarray(6, 8).toString('hex'),
      bytes.subarray(8, 10).toString('hex'),
      bytes.subarray(10, 16).toString('hex'),
    ].join('-');
  }

  static deriveKey(password: string, salt: Buffer): Buffer {
    return crypto.pbkdf2Sync(password, salt, 100000, 32, 'sha256');
  }

  static encrypt(data: string, key: Buffer): { encrypted: string; iv: string; authTag: string } {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    let encrypted = cipher.update(data, 'utf8', 'base64');
    encrypted += cipher.final('base64');
    return {
      encrypted,
      iv: iv.toString('base64'),
      authTag: cipher.getAuthTag().toString('base64'),
    };
  }

  static decrypt(encrypted: string, key: Buffer, iv: string, authTag: string): string {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
    decipher.setAuthTag(Buffer.from(authTag, 'base64'));
    let decrypted = decipher.update(encrypted, 'base64', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  }

  static importKey(pem: string): crypto.KeyObject {
    return crypto.createPublicKey(pem);
  }

  static exportKey(key: crypto.KeyObject, type: 'public' | 'private' = 'public'): string {
    return key.export({ format: 'pem', type }).toString();
  }
}

export class CryptoKeyGenerationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CryptoKeyGenerationError';
  }
}

export class SigningError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SigningError';
  }
}

export class VerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VerificationError';
  }
}