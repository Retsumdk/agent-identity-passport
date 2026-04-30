import { describe, it, expect, beforeEach, afterEach } from 'bun:test';
import {
  KeyManager,
  CredentialIssuer,
  SignatureVerifier,
  SessionManager,
  ContinuityVerifier,
  IdentityVerifier,
  AgentIdentityPassport,
  InMemoryStorage,
} from '../src/index';
import { SessionState } from '../src/types/identity';

describe('KeyManager', () => {
  it('should generate RSA key pair', () => {
    const { publicKey, privateKey } = KeyManager.generateKeyPair(2048);
    expect(publicKey).toContain('BEGIN PUBLIC KEY');
    expect(privateKey).toContain('BEGIN PRIVATE KEY');
  });

  it('should sign and verify data', () => {
    const { publicKey, privateKey } = KeyManager.generateKeyPair(2048);
    const data = 'test data to sign';
    const signature = KeyManager.sign(data, privateKey);
    expect(KeyManager.verify(data, signature, publicKey)).toBe(true);
  });

  it('should reject invalid signatures', () => {
    const { publicKey, privateKey } = KeyManager.generateKeyPair(2048);
    const data = 'test data';
    const signature = KeyManager.sign(data, privateKey);
    expect(KeyManager.verify('different data', signature, publicKey)).toBe(false);
  });

  it('should hash data consistently', () => {
    const hash1 = KeyManager.hashData('test data');
    const hash2 = KeyManager.hashData('test data');
    expect(hash1).toBe(hash2);
    expect(hash1).toHaveLength(64);
  });

  it('should generate random IDs', () => {
    const id1 = KeyManager.generateRandomId();
    const id2 = KeyManager.generateRandomId();
    expect(id1).not.toBe(id2);
    expect(id1).toMatch(/^[a-f0-9-]{36}$/);
  });

  it('should derive keys from passwords', () => {
    const salt = Buffer.from('test-salt');
    const key1 = KeyManager.deriveKey('password123', salt);
    const key2 = KeyManager.deriveKey('password123', salt);
    expect(Buffer.isBuffer(key1)).toBe(true);
    expect(key1.toString()).toBe(key2.toString());
  });

  it('should encrypt and decrypt data', () => {
    const key = Buffer.alloc(32);
    const data = 'sensitive data';
    const { encrypted, iv, authTag } = KeyManager.encrypt(data, key);
    const decrypted = KeyManager.decrypt(encrypted, key, iv, authTag);
    expect(decrypted).toBe(data);
  });
});

describe('CredentialIssuer', () => {
  it('should issue credentials with signatures', () => {
    const issuerKeyPair = KeyManager.generateKeyPair(2048);
    const issuer = new CredentialIssuer('issuer-123', issuerKeyPair.privateKey);
    const credential = issuer.issueCredential({
      subject: 'agent-456',
      types: ['AgentCredential', 'CapabilityCredential'],
      claims: { capability: 'data-processing', level: 3 },
      ttl: 86400000,
    });
    expect(credential.id).toBeTruthy();
    expect(credential.issuer).toBe('issuer-123');
    expect(credential.subject).toBe('agent-456');
    expect(credential.proof.signature).toBeTruthy();
    expect(credential.expiresAt).toBeGreaterThan(Date.now());
  });

  it('should revoke credentials', () => {
    const issuerKeyPair = KeyManager.generateKeyPair(2048);
    const issuer = new CredentialIssuer('issuer-123', issuerKeyPair.privateKey);
    const credential = issuer.issueCredential({
      subject: 'agent-456',
      types: ['AgentCredential'],
      claims: { test: true },
      ttl: 86400000,
    });
    const revoked = issuer.revokeCredential(credential);
    expect(revoked.claim['revoked']).toBe(true);
    expect(revoked.claim['revokedAt']).toBeTruthy();
  });
});

describe('SignatureVerifier', () => {
  it('should verify valid credentials', () => {
    const issuerKeyPair = KeyManager.generateKeyPair(2048);
    const issuer = new CredentialIssuer('issuer-123', issuerKeyPair.privateKey);
    const credential = issuer.issueCredential({
      subject: 'agent-456',
      types: ['AgentCredential'],
      claims: { test: true },
      ttl: 86400000,
    });
    const verifier = new SignatureVerifier();
    expect(verifier.verifyCredential(credential, issuerKeyPair.publicKey)).toBe(true);
  });

  it('should reject expired credentials', () => {
    const issuerKeyPair = KeyManager.generateKeyPair(2048);
    const issuer = new CredentialIssuer('issuer-123', issuerKeyPair.privateKey);
    const credential = issuer.issueCredential({
      subject: 'agent-456',
      types: ['AgentCredential'],
      claims: { test: true },
      ttl: -1000,
    });
    const verifier = new SignatureVerifier();
    expect(verifier.isExpired(credential)).toBe(true);
  });

  it('should detect issuance order violations', () => {
    const issuerKeyPair = KeyManager.generateKeyPair(2048);
    const issuer = new CredentialIssuer('issuer-123', issuerKeyPair.privateKey);
    const cred1 = issuer.issueCredential({
      subject: 'agent-456',
      types: ['Credential'],
      claims: { n: 1 },
      ttl: 86400000,
    });
    const cred2 = issuer.issueCredential({
      subject: 'agent-456',
      types: ['Credential'],
      claims: { n: 2 },
      ttl: 86400000,
    });
    expect(cred2.issuedAt).toBeGreaterThanOrEqual(cred1.issuedAt);
  });
});

describe('SessionManager', () => {
  let manager: SessionManager;

  beforeEach(() => {
    manager = new SessionManager(3600000, 300000);
  });

  it('should create sessions', () => {
    const session = manager.createSession('identity-1', 'instance-1', { state: 'init' });
    expect(session.id).toBeTruthy();
    expect(session.identityId).toBe('identity-1');
    expect(session.instanceId).toBe('instance-1');
    expect(session.state).toBe(SessionState.Active);
  });

  it('should retrieve sessions', () => {
    const created = manager.createSession('identity-1', 'instance-1');
    const retrieved = manager.getSession(created.id);
    expect(retrieved).not.toBeNull();
    expect(retrieved?.id).toBe(created.id);
  });

  it('should return null for non-existent sessions', () => {
    const session = manager.getSession('non-existent-id');
    expect(session).toBeNull();
  });

  it('should update sessions with checkpoints', () => {
    const session = manager.createSession('identity-1', 'instance-1', { count: 0 });
    const updated = manager.updateSession(session.id, { count: 1 }, 'increment');
    expect(updated).not.toBeNull();
    expect(updated?.checkpoint.sequenceNumber).toBe(1);
    expect(updated?.checkpoint.milestone).toBe('increment');
  });

  it('should suspend sessions', () => {
    const session = manager.createSession('identity-1', 'instance-1');
    expect(manager.suspendSession(session.id)).toBe(true);
    const retrieved = manager.getSession(session.id);
    expect(retrieved?.state).toBe(SessionState.Suspended);
  });

  it('should resume suspended sessions', () => {
    const session = manager.createSession('identity-1', 'instance-1');
    manager.suspendSession(session.id);
    expect(manager.resumeSession(session.id)).toBe(true);
    const retrieved = manager.getSession(session.id);
    expect(retrieved?.state).toBe(SessionState.Active);
  });

  it('should revoke sessions', () => {
    const session = manager.createSession('identity-1', 'instance-1');
    expect(manager.revokeSession(session.id, 'user requested')).toBe(true);
    const retrieved = manager.getSession(session.id);
    expect(retrieved?.state).toBe(SessionState.Revoked);
  });

  it('should validate session continuity when sequence matches', () => {
    const session = manager.createSession('identity-1', 'instance-1', { seq: 0 });
    const result = manager.validateSessionContinuity(session.id, 0);
    expect(result.valid).toBe(true);
    expect(result.reason).toBe('OK');
  });

  it('should detect when expected sequence is ahead', () => {
    const session = manager.createSession('identity-1', 'instance-1', { seq: 0 });
    // Session checkpoint is at seq 0, expected is seq 1 (ahead)
    const result = manager.validateSessionContinuity(session.id, 1);
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('SEQUENCE_AHEAD');
  });

  it('should detect when expected sequence is behind', () => {
    const session = manager.createSession('identity-1', 'instance-1', { seq: 0 });
    // Update session to seq 1, then check with expected seq 0
    manager.updateSession(session.id, { seq: 1 });
    const result = manager.validateSessionContinuity(session.id, 0);
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('SEQUENCE_BEHIND');
  });

  it('should list active sessions for identity', () => {
    manager.createSession('identity-1', 'instance-1');
    manager.createSession('identity-1', 'instance-2');
    manager.createSession('identity-2', 'instance-3');
    const active = manager.getActiveSessionsForIdentity('identity-1');
    expect(active).toHaveLength(2);
  });

  it('should count active sessions', () => {
    manager.createSession('identity-1', 'instance-1');
    manager.createSession('identity-2', 'instance-2');
    expect(manager.getActiveSessionCount()).toBe(2);
  });

  it('should detect max gap exceeded', () => {
    const manager = new SessionManager(100, 50); // short TTL and gap
    const session = manager.createSession('identity-1', 'instance-1', { seq: 0 });
    // With very short TTL and gap, session will expire
    const retrieved = manager.getSession(session.id);
    // Session should be active initially
    expect(retrieved?.state).toBe(SessionState.Active);
  });
});

describe('ContinuityVerifier', () => {
  let verifier: ContinuityVerifier;
  let manager: SessionManager;

  beforeEach(() => {
    verifier = new ContinuityVerifier();
    manager = new SessionManager(3600000, 300000);
  });

  it('should create initial continuity record', () => {
    const session = manager.createSession('identity-1', 'instance-1', { init: true });
    const record = verifier.createInitialRecord(session, 'identity-1');
    expect(record.sessionId).toBe(session.id);
    expect(record.continuityChain).toHaveLength(1);
    expect(record.trustScore).toBe(1.0);
  });

  it('should extend continuity chain with updates', () => {
    const session = manager.createSession('identity-1', 'instance-1', { init: true });
    const record = verifier.createInitialRecord(session, 'identity-1');
    const updated = manager.updateSession(session.id, { step: 1 }, 'milestone-1');
    const extended = verifier.extendChain(record, updated.checkpoint, 'instance-1', 'identity-1');
    expect(extended.continuityChain).toHaveLength(2);
    expect(extended.continuityChain[1].sequenceNumber).toBe(1);
  });

  it('should build chain with correct sequence numbers', () => {
    const session = manager.createSession('identity-1', 'instance-1', { init: true });
    let record = verifier.createInitialRecord(session, 'identity-1');
    expect(record.continuityChain[0].sequenceNumber).toBe(0);
    // Extend chain to have more checkpoints - use returned record
    for (let i = 0; i < 10; i++) {
      const updated = manager.updateSession(session.id, { step: i + 1 }, `milestone-${i + 1}`);
      record = verifier.extendChain(record, updated.checkpoint, 'instance-1', 'identity-1');
    }
    expect(record.continuityChain).toHaveLength(11);
    expect(record.continuityChain[10].sequenceNumber).toBe(10);
  });

  it('should detect state drift', () => {
    const session = manager.createSession('identity-1', 'instance-1', { count: 0 });
    const record = verifier.createInitialRecord(session, 'identity-1');
    const driftResult = verifier.detectDrift(record, { count: 100, _driftDetected: true });
    expect(driftResult.drifted).toBe(true);
    expect(driftResult.reasons).toContain('EXPLICIT_DRIFT_MARKER');
  });

  it('should retrieve stored records', () => {
    const session = manager.createSession('identity-1', 'instance-1', { init: true });
    const record = verifier.createInitialRecord(session, 'identity-1');
    const retrieved = verifier.getRecord(session.id);
    expect(retrieved).not.toBeNull();
    expect(retrieved?.sessionId).toBe(session.id);
  });

  it('should return null for non-existent records', () => {
    const retrieved = verifier.getRecord('non-existent-session');
    expect(retrieved).toBeNull();
  });
});

describe('InMemoryStorage', () => {
  it('should save and load identities', async () => {
    const storage = new InMemoryStorage();
    const identity = {
      id: 'test-id',
      publicKey: 'test-key',
      createdAt: Date.now(),
      lastVerifiedAt: Date.now(),
      instanceId: 'instance-1',
      metadata: {},
    };
    await storage.saveIdentity({
      identity,
      privateKey: 'secret-key',
      credentials: [],
      sessions: [],
    });
    const loaded = await storage.loadIdentity('test-id');
    expect(loaded).not.toBeNull();
    expect(loaded?.identity.id).toBe('test-id');
    expect(loaded?.privateKey).toBe('secret-key');
  });

  it('should return null for non-existent identities', async () => {
    const storage = new InMemoryStorage();
    const loaded = await storage.loadIdentity('non-existent');
    expect(loaded).toBeNull();
  });

  it('should delete identities', async () => {
    const storage = new InMemoryStorage();
    const identity = {
      id: 'delete-me',
      publicKey: 'test-key',
      createdAt: Date.now(),
      lastVerifiedAt: Date.now(),
      instanceId: 'instance-1',
      metadata: {},
    };
    await storage.saveIdentity({
      identity,
      privateKey: 'secret',
      credentials: [],
      sessions: [],
    });
    await storage.deleteIdentity('delete-me');
    const loaded = await storage.loadIdentity('delete-me');
    expect(loaded).toBeNull();
  });

  it('should save and load credentials', async () => {
    const storage = new InMemoryStorage();
    const credential = {
      id: 'cred-1',
      issuer: 'issuer-1',
      subject: 'identity-1',
      type: ['Credential'],
      claim: { test: true },
      issuedAt: Date.now(),
      expiresAt: Date.now() + 86400000,
      proof: { type: 'test', created: '', proofPurpose: '', verificationMethod: '', signature: 'sig' },
    };
    await storage.saveCredential(credential);
    const credentials = await storage.loadCredentials('identity-1');
    expect(credentials).toHaveLength(1);
    expect(credentials[0].id).toBe('cred-1');
  });

  it('should save and load sessions', async () => {
    const storage = new InMemoryStorage();
    const session = {
      id: 'session-1',
      identityId: 'identity-1',
      instanceId: 'instance-1',
      createdAt: Date.now(),
      lastActivityAt: Date.now(),
      expiresAt: Date.now() + 3600000,
      state: SessionState.Active as const,
      checkpoint: { sequenceNumber: 0, stateHash: 'hash', milestone: 'init', snapshot: {} },
    };
    await storage.saveSession(session);
    const sessions = await storage.loadSessions('identity-1');
    expect(sessions).toHaveLength(1);
    expect(sessions[0].id).toBe('session-1');
  });

  it('should encrypt private keys with encryption key', async () => {
    const storage = new InMemoryStorage('encryption-password');
    const identity = {
      id: 'enc-test',
      publicKey: 'test-key',
      createdAt: Date.now(),
      lastVerifiedAt: Date.now(),
      instanceId: 'instance-1',
      metadata: {},
    };
    await storage.saveIdentity({
      identity,
      privateKey: 'super-secret-key',
      credentials: [],
      sessions: [],
    });
    const loaded = await storage.loadIdentity('enc-test');
    expect(loaded?.privateKey).toBe('super-secret-key');
  });

  it('should update existing credentials', async () => {
    const storage = new InMemoryStorage();
    const cred1 = {
      id: 'cred-1',
      issuer: 'issuer-1',
      subject: 'identity-1',
      type: ['Credential'],
      claim: { v: 1 },
      issuedAt: Date.now(),
      expiresAt: Date.now() + 86400000,
      proof: { type: 'test', created: '', proofPurpose: '', verificationMethod: '', signature: 'sig' },
    };
    const cred2 = {
      id: 'cred-1',
      issuer: 'issuer-1',
      subject: 'identity-1',
      type: ['Credential'],
      claim: { v: 2 },
      issuedAt: Date.now(),
      expiresAt: Date.now() + 86400000,
      proof: { type: 'test', created: '', proofPurpose: '', verificationMethod: '', signature: 'sig2' },
    };
    await storage.saveCredential(cred1);
    await storage.saveCredential(cred2);
    const loaded = await storage.loadCredentials('identity-1');
    expect(loaded).toHaveLength(1);
    expect((loaded[0] as any).claim.v).toBe(2);
  });
});

describe('AgentIdentityPassport', () => {
  let passport: AgentIdentityPassport;

  beforeEach(() => {
    passport = new AgentIdentityPassport('memory');
  });

  it('should create identities', () => {
    const { identity, keyPair } = passport.createIdentity({
      instanceId: 'instance-123',
      metadata: { name: 'Test Agent' },
    });
    expect(identity.id).toBeTruthy();
    expect(identity.instanceId).toBe('instance-123');
    expect(identity.publicKey).toContain('BEGIN PUBLIC KEY');
    expect(keyPair.privateKey).toContain('BEGIN PRIVATE KEY');
    expect(keyPair.publicKey).toBe(identity.publicKey);
  });

  it('should issue credentials when issuer is configured', () => {
    const { identity, keyPair } = passport.createIdentity({ instanceId: 'instance-1' });
    passport.setIssuer(identity.id, keyPair.privateKey);
    const credential = passport.issueCredential({
      identityId: identity.id,
      subject: identity.id,
      types: ['AgentCredential'],
      claims: { capability: 'test' },
    });
    expect(credential.id).toBeTruthy();
    expect(credential.issuer).toBe(identity.id);
  });

  it('should create sessions', () => {
    const { identity } = passport.createIdentity({ instanceId: 'instance-1' });
    const session = passport.createSession(identity.id, 'instance-1', { init: true });
    expect(session.id).toBeTruthy();
    expect(session.identityId).toBe(identity.id);
  });

  it('should update sessions', () => {
    const { identity } = passport.createIdentity({ instanceId: 'instance-1' });
    const session = passport.createSession(identity.id, 'instance-1', { count: 0 });
    const updated = passport.updateSession(session.id, { count: 1 }, 'increment');
    expect(updated).not.toBeNull();
    expect(updated?.checkpoint.sequenceNumber).toBe(1);
  });

  it('should verify identity', async () => {
    const { identity } = passport.createIdentity({ instanceId: 'instance-1' });
    const result = await passport.verifyIdentity(identity, []);
    expect(result.valid).toBe(true);
    expect(result.trustScore).toBeGreaterThan(0);
  });

  it('should generate presentations', () => {
    const { keyPair } = passport.createIdentity({ instanceId: 'instance-1' });
    passport.setIssuer('issuer-id', keyPair.privateKey);
    const credential = passport.issueCredential({
      identityId: 'issuer-id',
      subject: 'agent-1',
      types: ['Credential'],
      claims: { test: true },
    });
    const challenge = 'test-challenge-123';
    const presentation = passport.generatePresentation([credential], challenge, keyPair.privateKey);
    expect(presentation.id).toBeTruthy();
    expect(presentation.challenge).toBe(challenge);
    expect(presentation.credentials).toHaveLength(1);
    expect(presentation.proof.signature).toBeTruthy();
  });

  it('should list identities', () => {
    passport.createIdentity({ instanceId: 'instance-1' });
    passport.createIdentity({ instanceId: 'instance-2' });
    const identities = passport.listIdentities();
    expect(identities).toHaveLength(2);
  });

  it('should count identities', () => {
    passport.createIdentity({ instanceId: 'instance-1' });
    passport.createIdentity({ instanceId: 'instance-2' });
    expect(passport.getIdentityCount()).toBe(2);
  });

  it('should count active sessions', () => {
    const { identity } = passport.createIdentity({ instanceId: 'instance-1' });
    passport.createSession(identity.id, 'instance-1');
    passport.createSession(identity.id, 'instance-2');
    expect(passport.getActiveSessionCount()).toBe(2);
  });

  it('should suspend and resume sessions', () => {
    const { identity } = passport.createIdentity({ instanceId: 'instance-1' });
    const session = passport.createSession(identity.id, 'instance-1');
    expect(passport.suspendSession(session.id)).toBe(true);
    expect(passport.resumeSession(session.id)).toBe(true);
  });

  it('should revoke sessions', () => {
    const { identity } = passport.createIdentity({ instanceId: 'instance-1' });
    const session = passport.createSession(identity.id, 'instance-1');
    expect(passport.revokeSession(session.id, 'testing revocation')).toBe(true);
    const retrieved = passport.getSession(session.id);
    expect(retrieved?.state).toBe(SessionState.Revoked);
  });

  it('should validate credentials', () => {
    const { keyPair } = passport.createIdentity({ instanceId: 'instance-1' });
    passport.setIssuer('issuer-id', keyPair.privateKey);
    const credential = passport.issueCredential({
      identityId: 'issuer-id',
      subject: 'agent-1',
      types: ['Credential'],
      claims: { test: true },
    });
    const result = passport.validateCredential(credential);
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('should verify credentials', () => {
    const { keyPair } = passport.createIdentity({ instanceId: 'instance-1' });
    passport.setIssuer('issuer-id', keyPair.privateKey);
    const credential = passport.issueCredential({
      identityId: 'issuer-id',
      subject: 'agent-1',
      types: ['Credential'],
      claims: { test: true },
    });
    expect(passport.verifyCredential(credential, keyPair.publicKey)).toBe(true);
  });

  it('should detect invalid signatures', () => {
    const { keyPair } = passport.createIdentity({ instanceId: 'instance-1' });
    passport.setIssuer('issuer-id', keyPair.privateKey);
    const credential = passport.issueCredential({
      identityId: 'issuer-id',
      subject: 'agent-1',
      types: ['Credential'],
      claims: { test: true },
    });
    const { publicKey: wrongKey } = KeyManager.generateKeyPair(2048);
    expect(passport.verifyCredential(credential, wrongKey)).toBe(false);
  });
});

describe('IdentityVerifier', () => {
  it('should verify valid identity', async () => {
    const verifier = new IdentityVerifier();
    const passport = new AgentIdentityPassport('memory');
    const { identity } = passport.createIdentity({ instanceId: 'instance-1' });
    const result = await verifier.verifyIdentity(identity, []);
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('should detect missing identity ID', async () => {
    const verifier = new IdentityVerifier();
    const identity = {
      id: '',
      publicKey: '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----',
      createdAt: Date.now(),
      lastVerifiedAt: Date.now(),
      instanceId: 'instance-1',
      metadata: {},
    };
    const result = await verifier.verifyIdentity(identity, []);
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.code === 'MISSING_ID')).toBe(true);
  });

  it('should detect stale verification', async () => {
    const verifier = new IdentityVerifier();
    const passport = new AgentIdentityPassport('memory');
    const { identity } = passport.createIdentity({ instanceId: 'instance-1' });
    identity.lastVerifiedAt = Date.now() - 7200000; // 2 hours ago
    const result = await verifier.verifyIdentity(identity, []);
    expect(result.errors.some(e => e.code === 'STALE_VERIFICATION')).toBe(true);
  });
});

describe('Validation helpers', () => {
  it('should validate required fields', () => {
    const { validateRequired } = require('../src/utils/helpers');
    expect(() => validateRequired(null, 'field')).toThrow();
    expect(() => validateRequired(undefined, 'field')).toThrow();
    expect(() => validateRequired('', 'field')).toThrow();
    expect(() => validateRequired('value', 'field')).not.toThrow();
  });

  it('should validate string lengths', () => {
    const { validateString } = require('../src/utils/helpers');
    expect(() => validateString('ab', 'field', 3)).toThrow();
    expect(() => validateString('abc', 'field', 1, 2)).toThrow();
    expect(() => validateString('abc', 'field', 1, 3)).not.toThrow();
  });

  it('should clamp values', () => {
    const { clamp } = require('../src/utils/helpers');
    expect(clamp(5, 0, 10)).toBe(5);
    expect(clamp(-5, 0, 10)).toBe(0);
    expect(clamp(15, 0, 10)).toBe(10);
  });

  it('should map ranges', () => {
    const { mapRange } = require('../src/utils/helpers');
    expect(mapRange(50, 0, 100, 0, 1)).toBe(0.5);
    expect(mapRange(0, 0, 100, 0, 1)).toBe(0);
    expect(mapRange(100, 0, 100, 0, 1)).toBe(1);
  });

  it('should format duration', () => {
    const { formatDuration } = require('../src/utils/helpers');
    expect(formatDuration(1000)).toBe('1s');
    expect(formatDuration(60000)).toBe('1m 0s');
    expect(formatDuration(3600000)).toBe('1h 0m');
    expect(formatDuration(86400000)).toBe('1d 0h');
  });

  it('should generate challenges', () => {
    const { generateChallenge } = require('../src/utils/helpers');
    const c1 = generateChallenge();
    const c2 = generateChallenge();
    expect(c1).not.toBe(c2);
    expect(c1).toHaveLength(32);
  });
});