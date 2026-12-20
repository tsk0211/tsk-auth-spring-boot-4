/**
 * Helper to read browser-accessible cookies (such as XSRF-TOKEN and _sid).
 * Note: HttpOnly cookies like _rf cannot be read by JavaScript.
 */
export function getCookie(name: string): string | null {
  if (typeof document === 'undefined') return null;
  const match = document.cookie.match(new RegExp('(^|;\\s*)(' + name + ')=([^;]*)'));
  return match ? decodeURIComponent(match[3]) : null;
}

export function getAllAccessibleCookies(): Record<string, string> {
  if (typeof document === 'undefined' || !document.cookie) return {};
  const cookies: Record<string, string> = {};
  document.cookie.split(';').forEach(c => {
    const [k, v] = c.trim().split('=');
    if (k) {
      cookies[k] = v ? decodeURIComponent(v) : '';
    }
  });
  return cookies;
}
