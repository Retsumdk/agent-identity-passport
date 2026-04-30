export interface AgentIdentity {
  id: string;
  publicKey: string;
  createdAt: number;
  lastVerifiedAt: number;
  instanceId: string;
  metadata: Record<string, unknown>;
}

export interface VerifiableCredential {
  id: string;
  issuer: string;
  subject: string;
  type: string[];
  claim: Record<string, unknown>;
  issuedAt: number;
  expiresAt: number;
  proof: CredentialProof;
}

export interface CredentialProof {
  type: string;
  created: string;
  proofPurpose: string;
  verificationMethod: string;
  signature: string;
}

export interface Session {
  id: string;
  identityId: string;
  instanceId: string;
  createdAt: number;
  lastActivityAt: number;
  expiresAt: number;
  state: SessionState;
  checkpoint: SessionCheckpoint;
}

export enum SessionState {
  Active = 'active',
  Suspended = 'suspended',
  Expired = 'expired',
  Revoked = 'revoked',
}

export interface SessionCheckpoint {
  sequenceNumber: number;
  stateHash: string;
  milestone: string;
  snapshot: Record<string, unknown>;
}

export interface IdentityOptions {
  keyAlgorithm: string;
  keyLength: number;
  credentialTTL: number;
  sessionTTL: number;
  maxSessionGap: number;
}

export interface VerificationResult {
  valid: boolean;
  verifiedAt: number;
  errors: VerificationError[];
  trustScore: number;
  details: Record<string, unknown>;
}

export interface VerificationError {
  code: string;
  message: string;
  field?: string;
}

export interface StoredIdentity {
  identity: AgentIdentity;
  privateKey: string;
  credentials: VerifiableCredential[];
  sessions: Session[];
}

export interface KeyPair {
  publicKey: string;
  privateKey: string;
}

export const DEFAULT_OPTIONS: IdentityOptions = {
  keyAlgorithm: 'RSA',
  keyLength: 2048,
  credentialTTL: 86400000,
  sessionTTL: 3600000,
  maxSessionGap: 300000,
};