import {
  AgentIdentity,
  VerifiableCredential,
  VerificationResult,
  VerificationError,
  StoredIdentity,
} from '../types/identity.js';
import { KeyManager } from '../crypto/keys.js';
import { SignatureVerifier } from '../credentials/verifiable-credentials.js';
import { ContinuityVerifier, ContinuityRecord } from '../session/continuity.js';

export class IdentityVerifier {
  private verifier = new SignatureVerifier();
  private continuityVerifier = new ContinuityVerifier();

  async verifyIdentity(identity: AgentIdentity, credentials: VerifiableCredential[]): Promise<VerificationResult> {
    const errors: VerificationError[] = [];
    const details: Record<string, unknown> = {};
    let trustScore = 1.0;

    if (!identity.id) {
      errors.push({ code: 'MISSING_ID', message: 'Identity ID is required' });
      trustScore -= 0.3;
    }

    if (!identity.publicKey || !this.isValidPublicKey(identity.publicKey)) {
      errors.push({ code: 'INVALID_PUBLIC_KEY', message: 'Identity public key is invalid or missing' });
      trustScore -= 0.4;
    }

    if (Date.now() - identity.lastVerifiedAt > 3600000) {
      errors.push({ code: 'STALE_VERIFICATION', message: 'Identity verification is older than 1 hour' });
      trustScore -= 0.2;
    }

    if (!identity.instanceId) {
      errors.push({ code: 'MISSING_INSTANCE', message: 'Identity instance ID is required' });
      trustScore -= 0.1;
    }

    let credentialScore = 0;
    for (const cred of credentials) {
      const validation = this.verifier.verifyCredential(cred, identity.publicKey);
      if (!validation) {
        errors.push({
          code: 'INVALID_CREDENTIAL',
          message: `Credential ${cred.id} failed signature verification`,
          field: 'credentials',
        });
        credentialScore -= 0.15;
      }
      if (this.verifier.isExpired(cred)) {
        errors.push({
          code: 'EXPIRED_CREDENTIAL',
          message: `Credential ${cred.id} has expired`,
          field: 'credentials',
        });
        credentialScore -= 0.1;
      }
    }
    trustScore += Math.max(credentialScore, -0.5);

    details.credentialCount = credentials.length;
    details.verificationTime = Date.now();
    details.publicKeyAlgorithm = this.extractKeyAlgorithm(identity.publicKey);

    return {
      valid: errors.length === 0,
      verifiedAt: Date.now(),
      errors,
      trustScore: Math.max(0, Math.min(1, trustScore)),
      details,
    };
  }

  async verifyCrossInstance(
    identity: AgentIdentity,
    targetInstanceId: string,
    continuityRecord: ContinuityRecord
  ): Promise<VerificationResult> {
    const errors: VerificationError[] = [];

    if (identity.instanceId === targetInstanceId) {
      return {
        valid: true,
        verifiedAt: Date.now(),
        errors: [],
        trustScore: 1.0,
        details: { mode: 'SAME_INSTANCE', instanceId: targetInstanceId },
      };
    }

    const chainResult = this.continuityVerifier.verifyChain(continuityRecord);
    if (!chainResult.valid) {
      errors.push({
        code: 'CHAIN_BROKEN',
        message: `Continuity chain is invalid: ${chainResult.breakReason}`,
      });
    }

    if (chainResult.breakDetected) {
      errors.push({
        code: 'BREAK_DETECTED',
        message: `Break detected at position ${chainResult.breakPosition}: ${chainResult.breakReason}`,
        field: 'continuityChain',
      });
    }

    return {
      valid: errors.length === 0 && chainResult.valid,
      verifiedAt: Date.now(),
      errors,
      trustScore: chainResult.trustScore,
      details: {
        mode: 'CROSS_INSTANCE',
        fromInstance: identity.instanceId,
        toInstance: targetInstanceId,
        chainLength: chainResult.chainLength,
        breakDetected: chainResult.breakDetected,
      },
    };
  }

  async verifyCredentialChain(credentials: VerifiableCredential[], publicKeys: string[]): Promise<VerificationResult> {
    const errors: VerificationError[] = [];

    if (credentials.length === 0) {
      errors.push({ code: 'EMPTY_CREDENTIALS', message: 'No credentials provided for chain verification' });
      return { valid: false, verifiedAt: Date.now(), errors, trustScore: 0, details: {} };
    }

    if (credentials.length !== publicKeys.length) {
      errors.push({
        code: 'KEY_MISMATCH',
        message: `Credential count (${credentials.length}) does not match public key count (${publicKeys.length})`,
      });
      return { valid: false, verifiedAt: Date.now(), errors, trustScore: 0, details: {} };
    }

    let validCount = 0;
    for (let i = 0; i < credentials.length; i++) {
      if (this.verifier.verifyCredential(credentials[i], publicKeys[i])) {
        validCount++;
      } else {
        errors.push({
          code: 'INVALID_CREDENTIAL_IN_CHAIN',
          message: `Credential at index ${i} failed verification`,
          field: `credentials[${i}]`,
        });
      }
    }

    for (let i = 1; i < credentials.length; i++) {
      const prev = credentials[i - 1];
      const curr = credentials[i];
      if (curr.issuedAt < prev.issuedAt) {
        errors.push({
          code: 'ISSUANCE_ORDER_VIOLATION',
          message: `Credential at index ${i} was issued before credential at index ${i - 1}`,
          field: `credentials[${i}].issuedAt`,
        });
      }
    }

    const trustScore = validCount / credentials.length;

    return {
      valid: errors.length === 0,
      verifiedAt: Date.now(),
      errors,
      trustScore,
      details: { validCount, totalCount: credentials.length },
    };
  }

  async verifySessionContinuity(
    identity: AgentIdentity,
    sessionId: string,
    expectedSequence: number,
    currentState: Record<string, unknown>
  ): Promise<VerificationResult> {
    const errors: VerificationError[] = [];
    let trustScore = 0.5;

    const record = this.continuityVerifier.getRecord(sessionId);
    if (!record) {
      errors.push({ code: 'NO_CONTINUITY_RECORD', message: 'No continuity record found for session' });
      return { valid: false, verifiedAt: Date.now(), errors, trustScore: 0, details: {} };
    }

    if (record.identityId !== identity.id) {
      errors.push({ code: 'IDENTITY_MISMATCH', message: 'Continuity record belongs to different identity' });
      return { valid: false, verifiedAt: Date.now(), errors, trustScore: 0, details: {} };
    }

    const chainResult = this.continuityVerifier.verifyChain(record);
    if (!chainResult.valid) {
      errors.push({
        code: 'CHAIN_INVALID',
        message: `Continuity chain verification failed: ${chainResult.breakReason}`,
      });
    }

    const driftResult = this.continuityVerifier.detectDrift(record, currentState);
    if (driftResult.drifted) {
      errors.push({
        code: 'STATE_DRIFT_DETECTED',
        message: `State drift detected with ${driftResult.confidence} confidence`,
      });
      trustScore -= driftResult.confidence * 0.3;
    }

    return {
      valid: errors.length === 0 && chainResult.valid && !driftResult.drifted,
      verifiedAt: Date.now(),
      errors,
      trustScore: Math.max(0, Math.min(1, chainResult.trustScore - (driftResult.confidence * 0.2))),
      details: {
        chainLength: chainResult.chainLength,
        breakDetected: chainResult.breakDetected,
        driftConfidence: driftResult.confidence,
        driftReasons: driftResult.reasons,
      },
    };
  }

  private isValidPublicKey(key: string): boolean {
    if (!key || typeof key !== 'string') return false;
    if (!key.includes('BEGIN PUBLIC KEY') && !key.includes('BEGIN RSA PUBLIC KEY')) {
      return false;
    }
    try {
      KeyManager.importKey(key);
      return true;
    } catch {
      return false;
    }
  }

  private extractKeyAlgorithm(publicKey: string): string {
    if (publicKey.includes('RSA')) return 'RSA';
    if (publicKey.includes('EC')) return 'EC';
    if (publicKey.includes('Ed25519') || publicKey.includes('x25519')) return 'Ed25519';
    return 'Unknown';
  }
}

export class IdentityRegistry {
  private identities: Map<string, StoredIdentity> = new Map();
  private instanceToIdentity: Map<string, string> = new Map();

  register(identity: AgentIdentity, privateKey: string, credentials: VerifiableCredential[]): void {
    if (this.identities.has(identity.id)) {
      throw new IdentityAlreadyExistsError(identity.id);
    }
    this.identities.set(identity.id, {
      identity,
      privateKey,
      credentials,
      sessions: [],
    });
    this.instanceToIdentity.set(identity.instanceId, identity.id);
  }

  get(identityId: string): StoredIdentity | null {
    return this.identities.get(identityId) || null;
  }

  getByInstanceId(instanceId: string): StoredIdentity | null {
    const identityId = this.instanceToIdentity.get(instanceId);
    if (!identityId) return null;
    return this.identities.get(identityId) || null;
  }

  getByPublicKey(publicKey: string): StoredIdentity | null {
    for (const stored of this.identities.values()) {
      if (stored.identity.publicKey === publicKey) {
        return stored;
      }
    }
    return null;
  }

  list(): AgentIdentity[] {
    return Array.from(this.identities.values()).map(s => s.identity);
  }

  revoke(identityId: string): boolean {
    const stored = this.identities.get(identityId);
    if (!stored) return false;
    this.instanceToIdentity.delete(stored.identity.instanceId);
    this.identities.delete(identityId);
    return true;
  }

  update(identityId: string, updates: Partial<AgentIdentity>): boolean {
    const stored = this.identities.get(identityId);
    if (!stored) return false;
    stored.identity = { ...stored.identity, ...updates };
    this.identities.set(identityId, stored);
    return true;
  }

  count(): number {
    return this.identities.size;
  }
}

export class IdentityAlreadyExistsError extends Error {
  constructor(identityId: string) {
    super(`Identity already exists: ${identityId}`);
    this.name = 'IdentityAlreadyExistsError';
  }
}