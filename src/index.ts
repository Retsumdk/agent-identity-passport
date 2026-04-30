import { KeyManager } from './crypto/keys.js';
import { CredentialIssuer, SignatureVerifier, PresentationGenerator, CredentialValidator } from './credentials/verifiable-credentials.js';
import { SessionManager } from './session/manager.js';
import { ContinuityVerifier } from './session/continuity.js';
import { IdentityVerifier, IdentityRegistry } from './verification/engine.js';
import { InMemoryStorage, FileStorage, StorageManager } from './storage/adapters.js';
import {
  AgentIdentity,
  VerifiableCredential,
  Session,
  KeyPair,
  IdentityOptions,
  DEFAULT_OPTIONS,
} from './types/identity.js';

export class AgentIdentityPassport {
  private registry: IdentityRegistry;
  private sessionManager: SessionManager;
  private verifier: IdentityVerifier;
  private credentialIssuer: CredentialIssuer | null = null;
  private credentialValidator: CredentialValidator;
  private presentationGenerator: PresentationGenerator;
  private storageManager: StorageManager;
  private continuityVerifier: ContinuityVerifier;

  constructor(storageAdapter?: 'memory' | 'file', storagePath?: string) {
    const adapter = storageAdapter === 'file' && storagePath
      ? new FileStorage(storagePath)
      : new InMemoryStorage();
    this.storageManager = new StorageManager(adapter);
    this.registry = new IdentityRegistry();
    this.sessionManager = new SessionManager();
    this.verifier = new IdentityVerifier();
    this.credentialValidator = new CredentialValidator();
    this.presentationGenerator = new PresentationGenerator();
    this.continuityVerifier = new ContinuityVerifier();
  }

  createIdentity(params: {
    instanceId: string;
    metadata?: Record<string, unknown>;
    options?: Partial<IdentityOptions>;
  }): { identity: AgentIdentity; keyPair: KeyPair } {
    const opts = { ...DEFAULT_OPTIONS, ...params.options };
    const keyPair = KeyManager.generateKeyPair(opts.keyLength);
    const id = KeyManager.generateRandomId();
    const identity: AgentIdentity = {
      id,
      publicKey: keyPair.publicKey,
      createdAt: Date.now(),
      lastVerifiedAt: Date.now(),
      instanceId: params.instanceId,
      metadata: params.metadata || {},
    };
    this.registry.register(identity, keyPair.privateKey, []);
    return { identity, keyPair };
  }

  async saveIdentity(identity: AgentIdentity, keyPair: KeyPair, credentials: VerifiableCredential[]): Promise<void> {
    const stored = { identity, privateKey: keyPair.privateKey, credentials, sessions: [] };
    await this.storageManager.save(stored);
  }

  async loadIdentity(identityId: string): Promise<AgentIdentity | null> {
    const stored = await this.storageManager.load(identityId);
    return stored?.identity || null;
  }

  issueCredential(params: {
    identityId: string;
    subject: string;
    types: string[];
    claims: Record<string, unknown>;
    ttl?: number;
  }): VerifiableCredential {
    if (!this.credentialIssuer) {
      throw new Error('Issuer not configured. Call setIssuer() first.');
    }
    const ttl = params.ttl || DEFAULT_OPTIONS.credentialTTL;
    return this.credentialIssuer.issueCredential({
      subject: params.subject,
      types: params.types,
      claims: params.claims,
      ttl,
    });
  }

  setIssuer(issuerId: string, privateKey: string): void {
    this.credentialIssuer = new CredentialIssuer(issuerId, privateKey);
  }

  verifyCredential(credential: VerifiableCredential, publicKey: string): boolean {
    return new SignatureVerifier().verifyCredential(credential, publicKey);
  }

  validateCredential(credential: VerifiableCredential): { valid: boolean; errors: Array<{ field: string; code: string; message: string }> } {
    return this.credentialValidator.validate(credential);
  }

  createSession(identityId: string, instanceId: string, initialState: Record<string, unknown> = {}): Session {
    return this.sessionManager.createSession(identityId, instanceId, initialState);
  }

  getSession(sessionId: string): Session | null {
    return this.sessionManager.getSession(sessionId);
  }

  updateSession(sessionId: string, newState: Record<string, unknown>, milestone?: string): Session | null {
    return this.sessionManager.updateSession(sessionId, newState, milestone);
  }

  suspendSession(sessionId: string): boolean {
    return this.sessionManager.suspendSession(sessionId);
  }

  resumeSession(sessionId: string): boolean {
    return this.sessionManager.resumeSession(sessionId);
  }

  revokeSession(sessionId: string, reason?: string): boolean {
    return this.sessionManager.revokeSession(sessionId, reason);
  }

  verifyIdentity(identity: AgentIdentity, credentials: VerifiableCredential[]): Promise<{
    valid: boolean;
    verifiedAt: number;
    errors: Array<{ code: string; message: string; field?: string }>;
    trustScore: number;
  }> {
    return this.verifier.verifyIdentity(identity, credentials);
  }

  verifyCrossInstance(identity: AgentIdentity, targetInstanceId: string, sessionId: string): Promise<{
    valid: boolean;
    verifiedAt: number;
    errors: Array<{ code: string; message: string; field?: string }>;
    trustScore: number;
  }> {
    const session = this.sessionManager.getSession(sessionId);
    if (!session) {
      return Promise.resolve({
        valid: false,
        verifiedAt: Date.now(),
        errors: [{ code: 'SESSION_NOT_FOUND', message: 'Session not found' }],
        trustScore: 0,
      });
    }
    const record = this.continuityVerifier.getRecord(sessionId);
    if (!record) {
      return Promise.resolve({
        valid: false,
        verifiedAt: Date.now(),
        errors: [{ code: 'NO_CONTINUITY_RECORD', message: 'Continuity record not found' }],
        trustScore: 0,
      });
    }
    return this.verifier.verifyCrossInstance(identity, targetInstanceId, record);
  }

  verifySessionContinuity(identity: AgentIdentity, sessionId: string, currentState: Record<string, unknown>): Promise<{
    valid: boolean;
    verifiedAt: number;
    errors: Array<{ code: string; message: string; field?: string }>;
    trustScore: number;
  }> {
    return this.verifier.verifySessionContinuity(identity, sessionId, 0, currentState);
  }

  generatePresentation(
    credentials: VerifiableCredential[],
    challenge: string,
    privateKey: string
  ) {
    return this.presentationGenerator.generatePresentation(credentials, challenge, privateKey);
  }

  listIdentities(): AgentIdentity[] {
    return this.registry.list();
  }

  getIdentityCount(): number {
    return this.registry.count();
  }

  getActiveSessionCount(): number {
    return this.sessionManager.getActiveSessionCount();
  }
}

export {
  KeyManager,
  CredentialIssuer,
  SignatureVerifier,
  PresentationGenerator,
  CredentialValidator,
  SessionManager,
  ContinuityVerifier,
  IdentityVerifier,
  IdentityRegistry,
  InMemoryStorage,
  FileStorage,
  StorageManager,
};

export type {
  AgentIdentity,
  VerifiableCredential,
  Session,
  KeyPair,
  IdentityOptions,
  CredentialProof,
  SessionCheckpoint,
  VerificationResult,
  VerificationError,
  ContinuityRecord,
  ContinuityNode,
} from './types/identity.js';

export { SessionState } from './types/identity.js';