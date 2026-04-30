import {
  Session,
  SessionState,
  SessionCheckpoint,
  AgentIdentity,
} from '../types/identity.js';
import { KeyManager } from '../crypto/keys.js';

export class SessionManager {
  private sessions: Map<string, Session> = new Map();
  private sessionTTL: number;
  private maxSessionGap: number;

  constructor(sessionTTL: number = 3600000, maxSessionGap: number = 300000) {
    this.sessionTTL = sessionTTL;
    this.maxSessionGap = maxSessionGap;
  }

  createSession(identityId: string, instanceId: string, initialState: Record<string, unknown> = {}): Session {
    const now = Date.now();
    const id = KeyManager.generateRandomId();
    const checkpoint = this.createCheckpoint(0, initialState, 'init');
    const session: Session = {
      id,
      identityId,
      instanceId,
      createdAt: now,
      lastActivityAt: now,
      expiresAt: now + this.sessionTTL,
      state: SessionState.Active,
      checkpoint,
    };
    this.sessions.set(id, session);
    this.cleanupExpiredSessions();
    return session;
  }

  getSession(sessionId: string): Session | null {
    const session = this.sessions.get(sessionId);
    if (!session) {
      return null;
    }
    if (session.state !== SessionState.Active) {
      return session;
    }
    if (Date.now() > session.expiresAt) {
      session.state = SessionState.Expired;
      this.sessions.set(sessionId, session);
      return session;
    }
    return session;
  }

  getActiveSessionsForIdentity(identityId: string): Session[] {
    const now = Date.now();
    const activeSessions: Session[] = [];
    for (const session of this.sessions.values()) {
      if (session.identityId === identityId && session.state === SessionState.Active) {
        if (now <= session.expiresAt) {
          activeSessions.push(session);
        } else {
          session.state = SessionState.Expired;
        }
      }
    }
    return activeSessions;
  }

  updateSession(sessionId: string, newState: Record<string, unknown>, milestone?: string): Session | null {
    const session = this.getSession(sessionId);
    if (!session) {
      return null;
    }
    if (session.state !== SessionState.Active) {
      throw new SessionStateError(`Cannot update session in ${session.state} state`);
    }
    session.lastActivityAt = Date.now();
    session.expiresAt = Date.now() + this.sessionTTL;
    session.checkpoint = this.createCheckpoint(
      session.checkpoint.sequenceNumber + 1,
      newState,
      milestone || `checkpoint-${session.checkpoint.sequenceNumber + 1}`
    );
    this.sessions.set(sessionId, session);
    return session;
  }

  suspendSession(sessionId: string): boolean {
    const session = this.getSession(sessionId);
    if (!session) {
      return false;
    }
    if (session.state !== SessionState.Active) {
      return false;
    }
    session.state = SessionState.Suspended;
    this.sessions.set(sessionId, session);
    return true;
  }

  resumeSession(sessionId: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session) {
      return false;
    }
    if (session.state !== SessionState.Suspended) {
      return false;
    }
    const gap = Date.now() - session.lastActivityAt;
    if (gap > this.maxSessionGap) {
      session.state = SessionState.Expired;
      this.sessions.set(sessionId, session);
      return false;
    }
    session.state = SessionState.Active;
    session.lastActivityAt = Date.now();
    session.expiresAt = Date.now() + this.sessionTTL;
    this.sessions.set(sessionId, session);
    return true;
  }

  revokeSession(sessionId: string, reason?: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session) {
      return false;
    }
    session.state = SessionState.Revoked;
    if (reason) {
      session.checkpoint.snapshot['_revocationReason'] = reason;
    }
    this.sessions.set(sessionId, session);
    return true;
  }

  validateSessionContinuity(sessionId: string, expectedSequence: number): ContinuityResult {
    const session = this.getSession(sessionId);
    if (!session) {
      return { valid: false, reason: 'SESSION_NOT_FOUND', gap: 0 };
    }
    if (session.state === SessionState.Expired) {
      return { valid: false, reason: 'SESSION_EXPIRED', gap: 0 };
    }
    if (session.state === SessionState.Revoked) {
      return { valid: false, reason: 'SESSION_REVOKED', gap: 0 };
    }
    if (session.state === SessionState.Suspended) {
      return { valid: false, reason: 'SESSION_SUSPENDED', gap: Date.now() - session.lastActivityAt };
    }
    if (expectedSequence > session.checkpoint.sequenceNumber) {
      return { valid: false, reason: 'SEQUENCE_AHEAD', gap: 0 };
    }
    if (expectedSequence < session.checkpoint.sequenceNumber) {
      return { valid: false, reason: 'SEQUENCE_BEHIND', gap: 0 };
    }
    const gap = Date.now() - session.lastActivityAt;
    if (gap > this.maxSessionGap) {
      return { valid: false, reason: 'MAX_GAP_EXCEEDED', gap };
    }
    return { valid: true, reason: 'OK', gap };
  }

  getSessionHistory(sessionId: string, limit: number = 10): SessionCheckpoint[] {
    const session = this.getSession(sessionId);
    if (!session) {
      return [];
    }
    const checkpoints: SessionCheckpoint[] = [session.checkpoint];
    if (session.checkpoint.snapshot['_history']) {
      const history = session.checkpoint.snapshot['_history'] as SessionCheckpoint[];
      checkpoints.push(...history.slice(-limit));
    }
    return checkpoints;
  }

  private createCheckpoint(seq: number, state: Record<string, unknown>, milestone: string): SessionCheckpoint {
    const stateHash = KeyManager.hashData(JSON.stringify(state));
    return {
      sequenceNumber: seq,
      stateHash,
      milestone,
      snapshot: { ...state, _history: [] },
    };
  }

  private cleanupExpiredSessions(): void {
    const now = Date.now();
    for (const [id, session] of this.sessions.entries()) {
      if (session.state === SessionState.Active && now > session.expiresAt) {
        session.state = SessionState.Expired;
      }
    }
  }

  getAllSessions(): Session[] {
    return Array.from(this.sessions.values());
  }

  getActiveSessionCount(): number {
    return this.getAllSessions().filter(s => s.state === SessionState.Active).length;
  }
}

export interface ContinuityResult {
  valid: boolean;
  reason: string;
  gap: number;
}

export class SessionStateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SessionStateError';
  }
}