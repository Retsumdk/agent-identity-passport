import { VerifiableCredential, CredentialProof, AgentIdentity } from '../types/identity.js';
import { KeyManager } from '../crypto/keys.js';

export class CredentialIssuer {
  constructor(private issuerId: string, private privateKey: string) {}

  issueCredential(params: {
    subject: string;
    types: string[];
    claims: Record<string, unknown>;
    ttl: number;
  }): VerifiableCredential {
    const now = Date.now();
    const id = KeyManager.generateRandomId();
    const credential: VerifiableCredential = {
      id,
      issuer: this.issuerId,
      subject: params.subject,
      type: params.types,
      claim: params.claims,
      issuedAt: now,
      expiresAt: now + params.ttl,
      proof: {
        type: 'RsaSignature2022',
        created: new Date(now).toISOString(),
        proofPurpose: 'assertionMethod',
        verificationMethod: `did:example:${this.issuerId}#keys-1`,
        signature: '',
      },
    };
    const dataToSign = this.canonicalizeCredential(credential);
    credential.proof.signature = KeyManager.sign(dataToSign, this.privateKey);
    return credential;
  }

  revokeCredential(credential: VerifiableCredential): VerifiableCredential {
    const revoked = { ...credential, claim: { ...credential.claim, revoked: true, revokedAt: Date.now() } };
    const dataToSign = this.canonicalizeCredential(revoked);
    revoked.proof = {
      ...credential.proof,
      signature: KeyManager.sign(dataToSign, this.privateKey),
    };
    return revoked;
  }

  private canonicalizeCredential(credential: VerifiableCredential): string {
    return JSON.stringify({
      id: credential.id,
      issuer: credential.issuer,
      subject: credential.subject,
      type: credential.type,
      claim: credential.claim,
      issuedAt: credential.issuedAt,
      expiresAt: credential.expiresAt,
    });
  }
}

export class SignatureVerifier {
  verifyCredential(credential: VerifiableCredential, publicKey: string): boolean {
    if (this.isExpired(credential)) {
      return false;
    }
    const { proof, ...credentialWithoutProof } = credential;
    const dataToVerify = JSON.stringify(credentialWithoutProof);
    return KeyManager.verify(dataToVerify, proof.signature, publicKey);
  }

  verifyProof(data: string, signature: string, publicKey: string): boolean {
    try {
      return KeyManager.verify(data, signature, publicKey);
    } catch {
      return false;
    }
  }

  isExpired(credential: VerifiableCredential): boolean {
    return Date.now() > credential.expiresAt;
  }

  isNotYetValid(credential: VerifiableCredential): boolean {
    return Date.now() < credential.issuedAt;
  }

  verifyCredentialChain(credentials: VerifiableCredential[], publicKeys: string[]): boolean {
    if (credentials.length === 0 || publicKeys.length === 0) {
      return false;
    }
    if (credentials.length !== publicKeys.length) {
      return false;
    }
    for (let i = 0; i < credentials.length; i++) {
      if (!this.verifyCredential(credentials[i], publicKeys[i])) {
        return false;
      }
    }
    return true;
  }
}

export class PresentationGenerator {
  generatePresentation(
    credentials: VerifiableCredential[],
    challenge: string,
    privateKey: string
  ): CredentialPresentation {
    const presentedCredentials = credentials.map(cred => ({
      id: cred.id,
      type: cred.type,
      claim: cred.claim,
    }));
    const presentation: CredentialPresentation = {
      id: KeyManager.generateRandomId(),
      type: ['VerifiablePresentation'],
      credentials: presentedCredentials,
      holder: credentials[0]?.subject || '',
      generatedAt: Date.now(),
      challenge,
    };
    const dataToSign = JSON.stringify(presentation);
    presentation.proof = {
      type: 'RsaSignature2022',
      created: new Date().toISOString(),
      proofPurpose: 'authentication',
      verificationMethod: `did:example:${presentation.holder}#keys-1`,
      signature: KeyManager.sign(dataToSign, privateKey),
    };
    return presentation;
  }
}

export interface CredentialPresentation {
  id: string;
  type: string[];
  credentials: Array<{ id: string; type: string[]; claim: Record<string, unknown> }>;
  holder: string;
  generatedAt: number;
  challenge: string;
  proof: {
    type: string;
    created: string;
    proofPurpose: string;
    verificationMethod: string;
    signature: string;
  };
}

export class CredentialValidator {
  private verifier = new SignatureVerifier();

  validate(credential: VerifiableCredential): ValidationResult {
    const errors: ValidationError[] = [];
    if (!credential.id) {
      errors.push({ field: 'id', code: 'MISSING_ID', message: 'Credential ID is required' });
    }
    if (!credential.issuer) {
      errors.push({ field: 'issuer', code: 'MISSING_ISSUER', message: 'Credential issuer is required' });
    }
    if (!credential.subject) {
      errors.push({ field: 'subject', code: 'MISSING_SUBJECT', message: 'Credential subject is required' });
    }
    if (!credential.type || credential.type.length === 0) {
      errors.push({ field: 'type', code: 'MISSING_TYPE', message: 'At least one credential type is required' });
    }
    if (this.verifier.isExpired(credential)) {
      errors.push({ field: 'expiresAt', code: 'EXPIRED', message: 'Credential has expired' });
    }
    if (this.verifier.isNotYetValid(credential)) {
      errors.push({ field: 'issuedAt', code: 'NOT_YET_VALID', message: 'Credential is not yet valid' });
    }
    if (!credential.proof || !credential.proof.signature) {
      errors.push({ field: 'proof.signature', code: 'MISSING_PROOF', message: 'Credential proof is required' });
    }
    return {
      valid: errors.length === 0,
      errors,
    };
  }

  validatePresentation(presentation: CredentialPresentation): ValidationResult {
    const errors: ValidationError[] = [];
    if (!presentation.id) {
      errors.push({ field: 'id', code: 'MISSING_ID', message: 'Presentation ID is required' });
    }
    if (!presentation.holder) {
      errors.push({ field: 'holder', code: 'MISSING_HOLDER', message: 'Presentation holder is required' });
    }
    if (!presentation.challenge) {
      errors.push({ field: 'challenge', code: 'MISSING_CHALLENGE', message: 'Presentation challenge is required' });
    }
    if (!presentation.credentials || presentation.credentials.length === 0) {
      errors.push({ field: 'credentials', code: 'MISSING_CREDENTIALS', message: 'At least one credential is required' });
    }
    return {
      valid: errors.length === 0,
      errors,
    };
  }
}

export interface ValidationResult {
  valid: boolean;
  errors: ValidationError[];
}

export interface ValidationError {
  field: string;
  code: string;
  message: string;
}