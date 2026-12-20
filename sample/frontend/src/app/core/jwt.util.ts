/**
 * Lightweight JWT decoding utility without external dependencies.
 * Note: Signature is not verified in the browser.
 */

export interface DecodedJwt<T = any> {
  header: {
    alg?: string;
    typ?: string;
    kid?: string;
    [key: string]: any;
  };
  payload: {
    sub?: string;
    exp?: number;
    iat?: number;
    nbf?: number;
    iss?: string;
    aud?: string | string[];
    sid?: string;
    userId?: string;
    email?: string;
    role?: string;
    roles?: string[];
    permissions?: string[];
    [key: string]: any;
  } & T;
  raw: {
    header: string;
    payload: string;
    signature: string;
  };
}

export function base64UrlDecode(str: string): string {
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4 !== 0) {
    base64 += '=';
  }
  try {
    return decodeURIComponent(
      atob(base64)
        .split('')
        .map(c => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
        .join('')
    );
  } catch {
    return atob(base64);
  }
}

export function decodeJwt<T = any>(token: string | null | undefined): DecodedJwt<T> | null {
  if (!token || typeof token !== 'string') {
    return null;
  }

  const parts = token.trim().split('.');
  if (parts.length !== 3) {
    return null;
  }

  try {
    const headerJson = base64UrlDecode(parts[0]);
    const payloadJson = base64UrlDecode(parts[1]);

    const header = JSON.parse(headerJson);
    const payload = JSON.parse(payloadJson);

    return {
      header,
      payload,
      raw: {
        header: parts[0],
        payload: parts[1],
        signature: parts[2]
      }
    };
  } catch {
    return null;
  }
}

export function isTokenExpired(token: string | null | undefined, skewSeconds = 0): boolean {
  const decoded = decodeJwt(token);
  if (!decoded || !decoded.payload.exp) {
    return true;
  }
  const now = Math.floor(Date.now() / 1000);
  return decoded.payload.exp <= now + skewSeconds;
}

export function getTokenRemainingSeconds(token: string | null | undefined): number {
  const decoded = decodeJwt(token);
  if (!decoded || !decoded.payload.exp) {
    return 0;
  }
  const now = Math.floor(Date.now() / 1000);
  return Math.max(0, decoded.payload.exp - now);
}
