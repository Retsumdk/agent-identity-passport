# Agent Identity Passport

[![Build](https://github.com/Retsumdk/agent-identity-passport/workflows/CI/badge.svg)](https://github.com/Retsumdk/agent-identity-passport/actions)
[![TypeScript](https://img.shields.io/badge/typescript-5.0-blue.svg)](https://www.typescriptlang.org/)
[![MIT License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-v1.0.0-orange.svg)](https://github.com/Retsumdk/agent-identity-passport/releases)

Cryptographic identity management for AI agents with verifiable credentials, session continuity, and cross-instance identity verification.

## Features

## Features

- **Cryptographic Identity Management**: RSA key pair generation, signing, and verification
- **Verifiable Credentials**: W3C-style credentials with proof signatures and expiration
- **Session Continuity**: Track and verify agent sessions across time with hash-chained checkpoints
- **Cross-Instance Identity**: Verify agent identity when migrating between instances
- **Multiple Storage Backends**: In-memory or file-based storage with optional encryption

## Installation

```bash
npm install
# or
bun install
```

## Usage

### Create an Agent Identity

```typescript
import { AgentIdentityPassport } from 'agent-identity-passport';

const passport = new AgentIdentityPassport('memory');

const { identity, keyPair } = passport.createIdentity({
  instanceId: 'agent-instance-123',
  metadata: { name: 'Data Processing Agent', version: '1.0' },
});

console.log(`Created identity: ${identity.id}`);
console.log(`Public key: ${identity.publicKey.slice(0, 50)}...`);
```

### Issue Credentials

```typescript
// Configure as issuer
passport.setIssuer(identity.id, keyPair.privateKey);

// Issue a capability credential
const credential = passport.issueCredential({
  identityId: identity.id,
  subject: 'agent-456',
  types: ['AgentCredential', 'CapabilityCredential'],
  claims: {
    capability: 'data-processing',
    level: 3,
    issuedBy: identity.id,
  },
  ttl: 86400000, // 24 hours
});

console.log(`Issued credential: ${credential.id}`);
```

### Manage Sessions

```typescript
// Create a session
const session = passport.createSession(
  identity.id,
  'instance-1',
  { task: 'initialization', seq: 0 }
);

// Update session with checkpoint
passport.updateSession(session.id, { seq: 1, task: 'processing' }, 'step-1');

// Suspend and resume
passport.suspendSession(session.id);
passport.resumeSession(session.id);

// Verify session continuity
const continuityResult = await passport.verifySessionContinuity(
  identity,
  session.id,
  currentAgentState
);
console.log(`Continuity valid: ${continuityResult.valid}`);
```

### Cross-Instance Verification

```typescript
// When agent migrates to new instance
const crossInstanceResult = await passport.verifyCrossInstance(
  identity,
  'new-instance-id',
  session.id
);

if (crossInstanceResult.valid) {
  console.log('Identity verified across instances');
  console.log(`Trust score: ${crossInstanceResult.trustScore}`);
}
```

### Generate Presentations

```typescript
const challenge = 'verify-my-identity-123';

const presentation = passport.generatePresentation(
  [credential],
  challenge,
  keyPair.privateKey
);

// Send presentation to verifier
console.log(`Presentation ID: ${presentation.id}`);
console.log(`Holder: ${presentation.holder}`);
```

## API Reference

### AgentIdentityPassport

#### `createIdentity(params)` → `{ identity: AgentIdentity, keyPair: KeyPair }`
Creates a new cryptographic identity for an agent.

#### `setIssuer(issuerId, privateKey)`
Configures the passport as a credential issuer.

#### `issueCredential(params)` → `VerifiableCredential`
Issues a signed verifiable credential.

#### `verifyCredential(credential, publicKey)` → `boolean`
Verifies a credential's signature.

#### `validateCredential(credential)` → `{ valid: boolean, errors: ValidationError[] }`
Validates credential structure and expiration.

#### `createSession(identityId, instanceId, initialState)` → `Session`
Creates a new session with checkpoint.

#### `updateSession(sessionId, newState, milestone)` → `Session`
Updates session and creates new checkpoint.

#### `suspendSession(sessionId)` → `boolean`
Suspends an active session.

#### `resumeSession(sessionId)` → `boolean`
Resumes a suspended session within the max gap time.

#### `revokeSession(sessionId, reason?)` → `boolean`
Revokes a session permanently.

#### `verifyIdentity(identity, credentials)` → `VerificationResult`
Full identity verification with trust scoring.

#### `verifyCrossInstance(identity, targetInstanceId, sessionId)` → `VerificationResult`
Verifies identity across instance migration.

#### `verifySessionContinuity(identity, sessionId, currentState)` → `VerificationResult`
Verifies session state hasn't drifted.

#### `generatePresentation(credentials, challenge, privateKey)` → `CredentialPresentation`
Creates a signed presentation for verification.

### KeyManager

#### `generateKeyPair(bits?)` → `KeyPair`
Generates RSA key pair.

#### `sign(data, privateKey)` → `string`
Signs data with private key.

#### `verify(data, signature, publicKey)` → `boolean`
Verifies signature.

#### `hashData(data)` → `string`
SHA-256 hash of data.

#### `generateRandomId()` → `string`
Generates UUID-style random ID.

#### `encrypt/decrypt(data, key)` → `EncryptedData`
AES-256-GCM encryption.

### SessionManager

#### `getSession(sessionId)` → `Session | null`
Retrieves session by ID.

#### `getActiveSessionsForIdentity(identityId)` → `Session[]`
Lists all active sessions for an identity.

#### `validateSessionContinuity(sessionId, expectedSequence)` → `ContinuityResult`
Validates session chain integrity.

#### `getSessionHistory(sessionId, limit?)` → `SessionCheckpoint[]`
Returns checkpoint history.

### ContinuityVerifier

#### `createInitialRecord(session, identityId)` → `ContinuityRecord`
Creates initial continuity chain.

#### `verifyChain(record)` → `ContinuityVerificationResult`
Verifies chain integrity and detects breaks.

#### `detectDrift(record, currentState)` → `DriftResult`
Detects state drift from expected.

#### `extendChain(record, checkpoint, instanceId, identityId)` → `ContinuityRecord`
Extends continuity chain with new checkpoint.

## Architecture

```
agent-identity-passport/
├── src/
│   ├── index.ts           # Main export
│   ├── types/
│   │   └── identity.ts    # Type definitions
│   ├── crypto/
│   │   └── keys.ts        # Key generation and crypto operations
│   ├── credentials/
│   │   └── verifiable-credentials.ts  # Credential issuance and verification
│   ├── session/
│   │   ├── manager.ts      # Session lifecycle management
│   │   └── continuity.ts   # Continuity chain verification
│   ├── verification/
│   │   └── engine.ts       # Identity verification engine
│   ├── storage/
│   │   └── adapters.ts     # Storage backends
│   └── utils/
│       └── helpers.ts      # Utility functions
└── tests/
    └── index.test.ts       # Test suite
```

## Key Concepts

### Verifiable Credentials
W3C-style credentials with RSA signatures. Each credential contains:
- Unique ID
- Issuer and subject
- Credential type(s)
- Claims (arbitrary JSON)
- Issuance and expiration timestamps
- Cryptographic proof

### Session Continuity
Sessions are tracked with hash-chained checkpoints. Each checkpoint contains:
- Sequence number
- State hash (SHA-256 of session state)
- Milestone label
- Snapshot of state

The continuity chain can be verified to ensure no breaks or regressions occurred.

### Cross-Instance Identity
When an agent migrates between instances, the continuity chain proves identity continuity. The verifier checks:
- Chain integrity (no breaks)
- Sequence progression
- Time gaps (within max allowed)
- Instance changes (must be authorized)

### Trust Scoring
Identity verification returns a trust score (0-1) based on:
- Public key validity
- Verification recency
- Credential validity
- Session continuity
- Chain length and consistency

## Running Tests

```bash
bun test
```

## License

MIT
## 🔗 Related Repos

- [agent-verification-trust](https://github.com/Retsumdk/agent-verification-trust) — Agent verification and trust system
- [agent-memory-store](https://github.com/Retsumdk/agent-memory-store) — Persistent memory storage for AI agents
- [agent-task-orchestrator](https://github.com/Retsumdk/agent-task-orchestrator) — Multi-agent workflow orchestration
