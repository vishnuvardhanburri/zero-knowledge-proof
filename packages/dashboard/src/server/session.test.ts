import { describe, it, expect } from 'vitest';
import { parseCookies } from './session.js';

describe('ZKP-012: dashboard parseCookies regression', () => {
  it('handles malformed percent-encoding without throwing URIError', () => {
    expect(() => parseCookies('zkdash=%E0%A4%A')).not.toThrow();
    const map = parseCookies('zkdash=%E0%A4%A; valid=hello%20world');
    expect(map.get('zkdash')).toBe('%E0%A4%A');
    expect(map.get('valid')).toBe('hello world');
  });
});
