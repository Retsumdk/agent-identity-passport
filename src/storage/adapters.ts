import {
  StoredIdentity,
  AgentIdentity,
  VerifiableCredential,
  Session,
  KeyPair,
} from '../types/identity.js';
import { KeyManager } from '../crypto/keys.js';

export interface StorageAdapter {
  saveIdentity(stored: StoredIdentity): Promise<void>;
  loadIdentity(identityId: string): Promise<StoredIdentity | null>;
  deleteIdentity(identityId: string): Promise<boolean>;
  saveCredential(credential: VerifiableCredential): Promise<void>;
  loadCredentials(identityId: string): Promise<VerifiableCredential[]>;
  saveSession(session: Session): Promise<void>;
  loadSessions(identityId: string): Promise<Session[]>;
  saveKeyPair(identityId: string, keyPair: KeyPair): Promise<void>;
  loadKeyPair(identityId: string): Promise<KeyPair | null>;
}

export class InMemoryStorage implements StorageAdapter {
  private identities: Map<string, StoredIdentity> = new Map();
  private credentials: Map<string, VerifiableCredential[]> = new Map();
  private sessions: Map<string, Session[]> = new Map();
  private keyPairs: Map<string, KeyPair> = new Map();
  private encryptionKey: Buffer | null = null;

  constructor(encryptionKey?: string) {
    if (encryptionKey) {
      const salt = Buffer.from('agent-identity-passport-salt', 'utf8');
      this.encryptionKey = KeyManager.deriveKey(encryptionKey, salt);
    }
  }

  async saveIdentity(stored: StoredIdentity): Promise<void> {
    if (this.encryptionKey) {
      stored.privateKey = this.encryptPrivateKey(stored.privateKey);
    }
    this.identities.set(stored.identity.id, stored);
  }

  async loadIdentity(identityId: string): Promise<StoredIdentity | null> {
    const stored = this.identities.get(identityId);
    if (!stored) return null;
    if (this.encryptionKey && stored.privateKey) {
      return { ...stored, privateKey: this.decryptPrivateKey(stored.privateKey) };
    }
    return stored;
  }

  async deleteIdentity(identityId: string): Promise<boolean> {
    this.credentials.delete(identityId);
    this.sessions.delete(identityId);
    this.keyPairs.delete(identityId);
    return this.identities.delete(identityId);
  }

  async saveCredential(credential: VerifiableCredential): Promise<void> {
    const existing = this.credentials.get(credential.subject) || [];
    const index = existing.findIndex(c => c.id === credential.id);
    if (index >= 0) {
      existing[index] = credential;
    } else {
      existing.push(credential);
    }
    this.credentials.set(credential.subject, existing);
  }

  async loadCredentials(identityId: string): Promise<VerifiableCredential[]> {
    return this.credentials.get(identityId) || [];
  }

  async saveSession(session: Session): Promise<void> {
    const existing = this.sessions.get(session.identityId) || [];
    const index = existing.findIndex(s => s.id === session.id);
    if (index >= 0) {
      existing[index] = session;
    } else {
      existing.push(session);
    }
    this.sessions.set(session.identityId, existing);
  }

  async loadSessions(identityId: string): Promise<Session[]> {
    return this.sessions.get(identityId) || [];
  }

  async saveKeyPair(identityId: string, keyPair: KeyPair): Promise<void> {
    this.keyPairs.set(identityId, keyPair);
  }

  async loadKeyPair(identityId: string): Promise<KeyPair | null> {
    return this.keyPairs.get(identityId) || null;
  }

  private encryptPrivateKey(privateKey: string): string {
    if (!this.encryptionKey) return privateKey;
    const { encrypted, iv, authTag } = KeyManager.encrypt(privateKey, this.encryptionKey);
    return `${encrypted}:${iv}:${authTag}`;
  }

  private decryptPrivateKey(encryptedKey: string): string {
    if (!this.encryptionKey) return encryptedKey;
    const [encrypted, iv, authTag] = encryptedKey.split(':');
    if (!encrypted || !iv || !authTag) return encryptedKey;
    return KeyManager.decrypt(encrypted, this.encryptionKey, iv, authTag);
  }
}

export class FileStorage implements StorageAdapter {
  constructor(private basePath: string) {}

  async saveIdentity(stored: StoredIdentity): Promise<void> {
    const { writeFileSync, mkdirSync } = await import('fs');
    const path = `${this.basePath}/identities/${stored.identity.id}.json`;
    mkdirSync(`${this.basePath}/identities`, { recursive: true });
    writeFileSync(path, JSON.stringify(stored, null, 2), 'utf8');
  }

  async loadIdentity(identityId: string): Promise<StoredIdentity | null> {
    try {
      const { readFileSync } = await import('fs');
      const path = `${this.basePath}/identities/${identityId}.json`;
      return JSON.parse(readFileSync(path, 'utf8')) as StoredIdentity;
    } catch {
      return null;
    }
  }

  async deleteIdentity(identityId: string): Promise<boolean> {
    try {
      const { unlinkSync } = await import('fs');
      unlinkSync(`${this.basePath}/identities/${identityId}.json`);
      return true;
    } catch {
      return false;
    }
  }

  async saveCredential(credential: VerifiableCredential): Promise<void> {
    const { writeFileSync, mkdirSync, readFileSync, existsSync } = await import('fs');
    const path = `${this.basePath}/credentials/${credential.subject}.json`;
    mkdirSync(`${this.basePath}/credentials`, { recursive: true });
    let credentials: VerifiableCredential[] = [];
    if (existsSync(path)) {
      credentials = JSON.parse(readFileSync(path, 'utf8'));
    }
    const index = credentials.findIndex(c => c.id === credential.id);
    if (index >= 0) {
      credentials[index] = credential;
    } else {
      credentials.push(credential);
    }
    writeFileSync(path, JSON.stringify(credentials, null, 2), 'utf8');
  }

  async loadCredentials(identityId: string): Promise<VerifiableCredential[]> {
    try {
      const { readFileSync } = await import('fs');
      const path = `${this.basePath}/credentials/${identityId}.json`;
      return JSON.parse(readFileSync(path, 'utf8'));
    } catch {
      return [];
    }
  }

  async saveSession(session: Session): Promise<void> {
    const { writeFileSync, mkdirSync, readFileSync, existsSync } = await import('fs');
    const path = `${this.basePath}/sessions/${session.identityId}.json`;
    mkdirSync(`${this.basePath}/sessions`, { recursive: true });
    let sessions: Session[] = [];
    if (existsSync(path)) {
      sessions = JSON.parse(readFileSync(path, 'utf8'));
    }
    const index = sessions.findIndex(s => s.id === session.id);
    if (index >= 0) {
      sessions[index] = session;
    } else {
      sessions.push(session);
    }
    writeFileSync(path, JSON.stringify(sessions, null, 2), 'utf8');
  }

  async loadSessions(identityId: string): Promise<Session[]> {
    try {
      const { readFileSync } = await import('fs');
      const path = `${this.basePath}/sessions/${identityId}.json`;
      return JSON.parse(readFileSync(path, 'utf8'));
    } catch {
      return [];
    }
  }

  async saveKeyPair(identityId: string, keyPair: KeyPair): Promise<void> {
    const { writeFileSync, mkdirSync } = await import('fs');
    const path = `${this.basePath}/keys/${identityId}.json`;
    mkdirSync(`${this.basePath}/keys`, { recursive: true });
    writeFileSync(path, JSON.stringify(keyPair, null, 2), 'utf8');
  }

  async loadKeyPair(identityId: string): Promise<KeyPair | null> {
    try {
      const { readFileSync } = await import('fs');
      const path = `${this.basePath}/keys/${identityId}.json`;
      return JSON.parse(readFileSync(path, 'utf8')) as KeyPair;
    } catch {
      return null;
    }
  }
}

export class StorageManager {
  constructor(private adapter: StorageAdapter) {}

  async save(stored: StoredIdentity): Promise<void> {
    await this.adapter.saveIdentity(stored);
    for (const cred of stored.credentials) {
      await this.adapter.saveCredential(cred);
    }
    for (const session of stored.sessions) {
      await this.adapter.saveSession(session);
    }
  }

  async load(identityId: string): Promise<StoredIdentity | null> {
    const stored = await this.adapter.loadIdentity(identityId);
    if (!stored) return null;
    stored.credentials = await this.adapter.loadCredentials(identityId);
    stored.sessions = await this.adapter.loadSessions(identityId);
    return stored;
  }

  async loadAll(): Promise<StoredIdentity[]> {
    return [];
  }
}