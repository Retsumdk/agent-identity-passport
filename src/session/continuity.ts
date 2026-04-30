import { Session, SessionState, SessionCheckpoint } from '../types/identity.js';
import { KeyManager } from '../crypto/keys.js';

export interface ContinuityRecord {
  sessionId: string;
  identityId: string;
  instanceId: string;
  continuityChain: ContinuityNode[];
  lastVerifiedAt: number;
  trustScore: number;
}

export interface ContinuityNode {
  sequenceNumber: number;
  stateHash: string;
  milestone: string;
  timestamp: number;
  instanceId: string;
  signedBy: string;
}

export interface ContinuityVerificationResult {
  valid: boolean;
  breakDetected: boolean;
  breakPosition?: number;
  breakReason?: string;
  chainLength: number;
  trustScore: number;
  details: Record<string, unknown>;
}

export class ContinuityVerifier {
  private chainCache: Map<string, ContinuityRecord> = new Map();

  verifyChain(record: ContinuityRecord): ContinuityVerificationResult {
    const chain = record.continuityChain;
    if (chain.length === 0) {
      return {
        valid: false,
        breakDetected: true,
        breakReason: 'EMPTY_CHAIN',
        chainLength: 0,
        trustScore: 0,
        details: {},
      };
    }
    for (let i = 1; i < chain.length; i++) {
      const prev = chain[i - 1];
      const curr = chain[i];
      if (curr.sequenceNumber <= prev.sequenceNumber) {
        return {
          valid: false,
          breakDetected: true,
          breakPosition: i,
          breakReason: 'SEQUENCE_REGRESSION',
          chainLength: chain.length,
          trustScore: 0,
          details: { atPosition: i, expectedGt: prev.sequenceNumber, got: curr.sequenceNumber },
        };
      }
      if (curr.timestamp < prev.timestamp) {
        return {
          valid: false,
          breakDetected: true,
          breakPosition: i,
          breakReason: 'TIMESTAMP_REGRESSION',
          chainLength: chain.length,
          trustScore: 0,
          details: { atPosition: i },
        };
      }
      if (prev.instanceId !== curr.instanceId && !this.isAuthorizedHandover(prev, curr)) {
        return {
          valid: false,
          breakDetected: true,
          breakPosition: i,
          breakReason: 'UNAUTHORIZED_INSTANCE_CHANGE',
          chainLength: chain.length,
          trustScore: 0,
          details: { from: prev.instanceId, to: curr.instanceId },
        };
      }
    }
    const timeGaps = this.calculateTimeGaps(chain);
    const avgGap = timeGaps.reduce((a, b) => a + b, 0) / timeGaps.length;
    const gapVariance = timeGaps.reduce((sum, gap) => sum + Math.pow(gap - avgGap, 2), 0) / timeGaps.length;
    const trustScore = this.calculateTrustScore(chain.length, avgGap, gapVariance);
    return {
      valid: trustScore >= 0.6,
      breakDetected: false,
      chainLength: chain.length,
      trustScore,
      details: { avgGap, gapVariance },
    };
  }

  extendChain(record: ContinuityRecord, checkpoint: SessionCheckpoint, instanceId: string, identityId: string): ContinuityRecord {
    const node: ContinuityNode = {
      sequenceNumber: checkpoint.sequenceNumber,
      stateHash: checkpoint.stateHash,
      milestone: checkpoint.milestone,
      timestamp: Date.now(),
      instanceId,
      signedBy: identityId,
    };
    const extendedChain = [...record.continuityChain, node];
    const trustScore = this.calculateChainTrustScore(extendedChain);
    const updated: ContinuityRecord = {
      ...record,
      continuityChain: extendedChain,
      lastVerifiedAt: Date.now(),
      trustScore,
    };
    this.chainCache.set(record.sessionId, updated);
    return updated;
  }

  createInitialRecord(session: Session, identityId: string): ContinuityRecord {
    const initialNode: ContinuityNode = {
      sequenceNumber: 0,
      stateHash: session.checkpoint.stateHash,
      milestone: session.checkpoint.milestone,
      timestamp: session.createdAt,
      instanceId: session.instanceId,
      signedBy: identityId,
    };
    const record: ContinuityRecord = {
      sessionId: session.id,
      identityId,
      instanceId: session.instanceId,
      continuityChain: [initialNode],
      lastVerifiedAt: Date.now(),
      trustScore: 1.0,
    };
    this.chainCache.set(session.id, record);
    return record;
  }

  getRecord(sessionId: string): ContinuityRecord | null {
    return this.chainCache.get(sessionId) || null;
  }

  detectDrift(record: ContinuityRecord, currentState: Record<string, unknown>): DriftResult {
    const lastNode = record.continuityChain[record.continuityChain.length - 1];
    if (!lastNode) {
      return { drifted: false, confidence: 0, reasons: [] };
    }
    const currentHash = KeyManager.hashData(JSON.stringify(currentState));
    const stateMatches = currentHash === lastNode.stateHash;
    if (stateMatches) {
      return { drifted: false, confidence: 1.0, reasons: [] };
    }
    const reasons = this.analyzeDriftReasons(lastNode.stateHash, currentState);
    const confidence = this.calculateDriftConfidence(currentState, reasons);
    return {
      drifted: true,
      confidence,
      reasons,
    };
  }

  private calculateTimeGaps(chain: ContinuityNode[]): number[] {
    const gaps: number[] = [];
    for (let i = 1; i < chain.length; i++) {
      gaps.push(chain[i].timestamp - chain[i - 1].timestamp);
    }
    return gaps;
  }

  private calculateTrustScore(chainLength: number, avgGap: number, gapVariance: number): number {
    const lengthScore = Math.min(chainLength / 10, 1) * 0.4;
    const gapScore = Math.max(0, 1 - avgGap / 3600000) * 0.3;
    const varianceScore = Math.max(0, 1 - gapVariance / (3600000 * 3600000)) * 0.3;
    return Math.min(lengthScore + gapScore + varianceScore, 1);
  }

  private calculateChainTrustScore(chain: ContinuityNode[]): number {
    if (chain.length < 2) return 1.0;
    const timeGaps = this.calculateTimeGaps(chain);
    const avgGap = timeGaps.reduce((a, b) => a + b, 0) / timeGaps.length;
    const gapVariance = timeGaps.reduce((sum, gap) => sum + Math.pow(gap - avgGap, 2), 0) / timeGaps.length;
    return this.calculateTrustScore(chain.length, avgGap, gapVariance);
  }

  private isAuthorizedHandover(prev: ContinuityNode, curr: ContinuityNode): boolean {
    return curr.sequenceNumber === prev.sequenceNumber + 1 && curr.signedBy === prev.signedBy;
  }

  private analyzeDriftReasons(expectedHash: string, currentState: Record<string, unknown>): string[] {
    const reasons: string[] = [];
    if (!currentState || Object.keys(currentState).length === 0) {
      reasons.push('STATE_EMPTY');
    }
    if (currentState['_driftDetected']) {
      reasons.push('EXPLICIT_DRIFT_MARKER');
    }
    if (currentState['_instanceId'] && currentState['_instanceId'] !== currentState['_originalInstance']) {
      reasons.push('INSTANCE_CHANGE');
    }
    return reasons;
  }

  private calculateDriftConfidence(currentState: Record<string, unknown>, reasons: string[]): number {
    if (reasons.length === 0) return 0.5;
    if (reasons.includes('EXPLICIT_DRIFT_MARKER')) return 0.9;
    if (reasons.includes('INSTANCE_CHANGE')) return 0.7;
    return 0.5;
  }
}

export interface DriftResult {
  drifted: boolean;
  confidence: number;
  reasons: string[];
}