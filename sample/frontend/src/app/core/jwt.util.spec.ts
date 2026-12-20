import { decodeJwt, isTokenExpired, getTokenRemainingSeconds, base64UrlDecode } from './jwt.util';

describe('jwt.util', () => {
  // A test JWT: header = {"alg":"RS256","typ":"JWT","kid":"key-1"}, payload = {"sub":"user-42","sid":"sess-99","email":"demo@example.com","role":"USER","permissions":["item:read"],"exp":2000000000,"iat":1600000000}
  const testToken =
    'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0xIn0.' +
    'eyJzdWIiOiJ1c2VyLTQyIiwic2lkIjoic2Vzcy05OSIsImVtYWlsIjoiZGVtb0BleGFtcGxlLmNvbSIsInJvbGUiOiJVU0VSIiwicGVybWlzc2lvbnMiOlsiaXRlbTpyZWFkIl0sImV4cCI6MjAwMDAwMDAwMCwiaWF0IjoxNjAwMDAwMDAwfQ.' +
    'dummy-signature-part';

  it('should decode a valid JWT with claims and header', () => {
    const decoded = decodeJwt(testToken);
    expect(decoded).not.toBeNull();
    expect(decoded?.header.alg).toBe('RS256');
    expect(decoded?.header.kid).toBe('key-1');
    expect(decoded?.payload.sub).toBe('user-42');
    expect(decoded?.payload.sid).toBe('sess-99');
    expect(decoded?.payload.email).toBe('demo@example.com');
    expect(decoded?.payload.role).toBe('USER');
    expect(decoded?.payload.permissions).toEqual(['item:read']);
    expect(decoded?.payload.exp).toBe(2000000000);
  });

  it('should reject garbage tokens gracefully', () => {
    expect(decodeJwt(null)).toBeNull();
    expect(decodeJwt(undefined)).toBeNull();
    expect(decodeJwt('')).toBeNull();
    expect(decodeJwt('not.a.valid.jwt')).toBeNull();
    expect(decodeJwt('just-one-part')).toBeNull();
    expect(decodeJwt('two.parts')).toBeNull();
    expect(decodeJwt('invalid-base64.invalid-payload.signature')).toBeNull();
  });

  it('should correctly calculate expiry', () => {
    // Expired token (exp in the past: 100000)
    const expiredToken =
      'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.' +
      'eyJzdWIiOiIxMjMiLCJleHAiOjEwMDAwMH0.' +
      'signature';
    expect(isTokenExpired(expiredToken)).toBeTrue();
    expect(getTokenRemainingSeconds(expiredToken)).toBe(0);

    // Future token (exp: 2000000000 - roughly year 2033)
    expect(isTokenExpired(testToken)).toBeFalse();
    expect(getTokenRemainingSeconds(testToken)).toBeGreaterThan(1000);
  });
});
