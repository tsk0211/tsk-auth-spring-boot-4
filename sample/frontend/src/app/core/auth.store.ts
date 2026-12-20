import { Injectable, signal, computed, effect } from '@angular/core';
import { decodeJwt, DecodedJwt, getTokenRemainingSeconds, isTokenExpired } from './jwt.util';

export interface UserSession {
  userId: string;
  email: string;
  role?: string;
  roles?: string[];
  permissions?: string[];
  sessionId?: string;
}

export interface LoginFactorChallenge {
  status: 'mfa' | 'pending' | 'active';
  loginId?: string;
  next?: string;
  factors?: string[];
  factorId?: string;
  challenge?: any;
}

@Injectable({
  providedIn: 'root'
})
export class AuthStore {
  // In-memory access token ONLY — never stored in localStorage / sessionStorage
  readonly accessToken = signal<string | null>(null);
  readonly sessionId = signal<string | null>(null);
  readonly user = signal<UserSession | null>(null);
  readonly pendingLogin = signal<LoginFactorChallenge | null>(null);

  // Settings
  readonly autoRefresh = signal<boolean>(true);
  readonly maskSecrets = signal<boolean>(true);

  // Countdown timer in seconds
  readonly remainingSeconds = signal<number>(0);

  // Decoded token computation
  readonly decodedToken = computed<DecodedJwt | null>(() => {
    const token = this.accessToken();
    return token ? decodeJwt(token) : null;
  });

  readonly isAuthenticated = computed<boolean>(() => {
    return !!this.accessToken() && !isTokenExpired(this.accessToken());
  });

  readonly hasRole = (role: string) => {
    const u = this.user();
    if (!u) return false;
    if (u.role === role) return true;
    return !!(u.roles && u.roles.includes(role));
  };

  readonly hasPermission = (permission: string) => {
    const u = this.user();
    return !!(u?.permissions && u.permissions.includes(permission));
  };

  private timerInterval: any = null;

  constructor() {
    // Start countdown timer updates
    if (typeof window !== 'undefined') {
      this.timerInterval = setInterval(() => {
        const token = this.accessToken();
        if (token) {
          const rem = getTokenRemainingSeconds(token);
          this.remainingSeconds.set(rem);
        } else {
          this.remainingSeconds.set(0);
        }
      }, 1000);
    }
  }

  setSession(data: {
    accessToken: string;
    sessionId?: string;
    userId?: string;
    email?: string;
    role?: string;
    roles?: string[];
    permissions?: string[];
  }): void {
    this.accessToken.set(data.accessToken);
    if (data.sessionId) {
      this.sessionId.set(data.sessionId);
    }

    const decoded = decodeJwt(data.accessToken);
    const userId = data.userId || decoded?.payload.userId || decoded?.payload.sub || '';
    const email = data.email || decoded?.payload.email || '';
    const role = data.role || decoded?.payload.role || '';
    const roles = data.roles || decoded?.payload.roles || (role ? [role] : []);
    const permissions = data.permissions || decoded?.payload.permissions || [];
    const sid = data.sessionId || decoded?.payload.sid || this.sessionId() || undefined;

    this.user.set({
      userId,
      email,
      role,
      roles,
      permissions,
      sessionId: sid
    });

    if (sid) {
      this.sessionId.set(sid);
    }

    this.pendingLogin.set(null);
    this.remainingSeconds.set(getTokenRemainingSeconds(data.accessToken));
  }

  updateToken(newToken: string): void {
    this.accessToken.set(newToken);
    const decoded = decodeJwt(newToken);
    if (decoded) {
      const currentUser = this.user();
      this.user.set({
        userId: currentUser?.userId || decoded.payload.userId || decoded.payload.sub || '',
        email: currentUser?.email || decoded.payload.email || '',
        role: decoded.payload.role || currentUser?.role,
        roles: decoded.payload.roles || currentUser?.roles,
        permissions: decoded.payload.permissions || currentUser?.permissions,
        sessionId: decoded.payload.sid || currentUser?.sessionId
      });
      if (decoded.payload.sid) {
        this.sessionId.set(decoded.payload.sid);
      }
    }
    this.remainingSeconds.set(getTokenRemainingSeconds(newToken));
  }

  setPendingLogin(pendingOrLoginId: LoginFactorChallenge | string | null, email?: string | null): void {
    if (pendingOrLoginId === null) {
      this.pendingLogin.set(null);
    } else if (typeof pendingOrLoginId === 'string') {
      this.pendingLogin.set({ status: 'pending', loginId: pendingOrLoginId, factors: [] });
    } else {
      this.pendingLogin.set(pendingOrLoginId);
    }
  }

  /** Convenience: set only the access token (updates countdown) */
  setAccessToken(token: string): void {
    this.accessToken.set(token);
    this.remainingSeconds.set(getTokenRemainingSeconds(token));
  }

  /** Convenience: set only the session id */
  setSessionId(id: string): void {
    this.sessionId.set(id);
  }

  /** Convenience: set user info from a decoded JWT or profile */
  setUser(info: Partial<UserSession> & { sub?: string }): void {
    const existing = this.user();
    this.user.set({
      userId: info.sub ?? info.userId ?? existing?.userId ?? '',
      email: info.email ?? existing?.email ?? '',
      role: info.role ?? existing?.role,
      roles: info.roles ?? existing?.roles,
      permissions: info.permissions ?? existing?.permissions,
      sessionId: info.sessionId ?? existing?.sessionId,
    });
  }

  clearSession(): void {
    this.accessToken.set(null);
    this.sessionId.set(null);
    this.user.set(null);
    this.pendingLogin.set(null);
    this.remainingSeconds.set(0);
  }

  toggleAutoRefresh(): void {
    this.autoRefresh.update(val => !val);
  }

  toggleMaskSecrets(): void {
    this.maskSecrets.update(val => !val);
  }
}
