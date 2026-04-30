import { KeyManager } from '../crypto/keys.js';

export function formatTimestamp(timestamp: number): string {
  return new Date(timestamp).toISOString();
}

export function parseTimestamp(isoString: string): number {
  return new Date(isoString).getTime();
}

export function isExpired(expiresAt: number): boolean {
  return Date.now() > expiresAt;
}

export function isNotYetValid(issuedAt: number): boolean {
  return Date.now() < issuedAt;
}

export function timeUntil(targetTimestamp: number): number {
  return Math.max(0, targetTimestamp - Date.now());
}

export function timeSince(timestamp: number): number {
  return Math.max(0, Date.now() - timestamp);
}

export function formatDuration(ms: number): string {
  const seconds = Math.floor(ms / 1000);
  const minutes = Math.floor(seconds / 60);
  const hours = Math.floor(minutes / 60);
  const days = Math.floor(hours / 24);

  if (days > 0) return `${days}d ${hours % 24}h`;
  if (hours > 0) return `${hours}h ${minutes % 60}m`;
  if (minutes > 0) return `${minutes}m ${seconds % 60}s`;
  return `${seconds}s`;
}

export function generateChallenge(length: number = 32): string {
  return KeyManager.generateRandomId().replace(/-/g, '').slice(0, length);
}

export function validateDidFormat(did: string): boolean {
  return /^did:[a-z]+:[a-zA-Z0-9]+$/.test(did);
}

export function parseDid(did: string): { method: string; id: string } | null {
  const match = did.match(/^did:([^:]+):(.+)$/);
  if (!match) return null;
  return { method: match[1], id: match[2] };
}

export function formatFingerprint(publicKeyHash: string): string {
  const chunks = publicKeyHash.match(/.{1,4}/g) || [];
  return chunks.slice(0, 8).join(':');
}

export function generateVerificationMethod(identityId: string, keyIndex: number = 1): string {
  return `did:example:${identityId}#keys-${keyIndex}`;
}

export function sanitizeIdentityMetadata(metadata: Record<string, unknown>): Record<string, unknown> {
  const sanitized: Record<string, unknown> = {};
  const forbiddenKeys = ['privateKey', 'secret', 'password', 'token', 'credential'];
  for (const [key, value] of Object.entries(metadata)) {
    if (!forbiddenKeys.includes(key.toLowerCase())) {
      sanitized[key] = typeof value === 'string' ? value.replace(/./g, '*') : value;
    }
  }
  return sanitized;
}

export function mergeMetadata(base: Record<string, unknown>, updates: Record<string, unknown>): Record<string, unknown> {
  return { ...base, ...updates };
}

export class ValidationError extends Error {
  constructor(message: string, public field?: string) {
    super(message);
    this.name = 'ValidationError';
  }
}

export function validateRequired(value: unknown, fieldName: string): void {
  if (value === null || value === undefined || value === '') {
    throw new ValidationError(`${fieldName} is required`, fieldName);
  }
}

export function validateString(value: unknown, fieldName: string, minLength: number = 1, maxLength: number = 1000): void {
  validateRequired(value, fieldName);
  if (typeof value !== 'string') {
    throw new ValidationError(`${fieldName} must be a string`, fieldName);
  }
  if (value.length < minLength) {
    throw new ValidationError(`${fieldName} must be at least ${minLength} characters`, fieldName);
  }
  if (value.length > maxLength) {
    throw new ValidationError(`${fieldName} must be at most ${maxLength} characters`, fieldName);
  }
}

export function validateNumber(value: unknown, fieldName: string, min?: number, max?: number): void {
  if (typeof value !== 'number' || isNaN(value)) {
    throw new ValidationError(`${fieldName} must be a valid number`, fieldName);
  }
  if (min !== undefined && value < min) {
    throw new ValidationError(`${fieldName} must be at least ${min}`, fieldName);
  }
  if (max !== undefined && value > max) {
    throw new ValidationError(`${fieldName} must be at most ${max}`, fieldName);
  }
}

export function validateEnum<T>(value: T, fieldName: string, allowedValues: T[]): void {
  if (!allowedValues.includes(value)) {
    throw new ValidationError(
      `${fieldName} must be one of: ${allowedValues.join(', ')}`,
      fieldName
    );
  }
}

export function clamp(value: number, min: number, max: number): number {
  return Math.min(Math.max(value, min), max);
}

export function lerp(start: number, end: number, t: number): number {
  return start + (end - start) * clamp(t, 0, 1);
}

export function mapRange(value: number, inMin: number, inMax: number, outMin: number, outMax: number): number {
  return ((value - inMin) * (outMax - outMin)) / (inMax - inMin) + outMin;
}