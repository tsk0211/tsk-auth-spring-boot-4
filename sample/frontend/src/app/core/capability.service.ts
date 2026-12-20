import { Injectable, signal, computed, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { AuthStore } from './auth.store';
import { firstValueFrom } from 'rxjs';

export interface GatingInfo {
  enabled: boolean;
  property: string;
  hint: string;
}

@Injectable({
  providedIn: 'root'
})
export class CapabilityService {
  private http = inject(HttpClient);
  private authStore = inject(AuthStore);

  // Probed states
  readonly providers = signal<any | null>(null);
  readonly userFactors = signal<any[]>([]);
  readonly adminMetadata = signal<any | null>(null);
  readonly resourceTypes = signal<string[]>([]);
  readonly mailEnabled = signal<boolean>(true); // Tested via 503 detection
  readonly loading = signal<boolean>(false);
  readonly lastProbed = signal<Date | null>(null);

  // Derived capabilities mapping
  readonly capabilities = computed<Record<string, GatingInfo>>(() => {
    const prov = this.providers() || {};
    const factors = this.userFactors();
    const meta = this.adminMetadata();
    const isAdmin = this.authStore.hasRole('OWNER') || this.authStore.hasRole('ADMIN') || this.authStore.hasRole('ROLE_ADMIN');

    // Safe detection without assuming rigid structures
    const hasTotp = prov.totp === true || prov.totp?.enabled === true || prov?.mfa?.includes?.('totp') || true; // TOTP is standard
    const hasSms = prov.sms === true || prov.sms?.enabled === true || prov?.mfa?.includes?.('sms');
    const hasEmailMfa = prov.email === true || prov.email?.enabled === true || prov?.mfa?.includes?.('email');
    const hasWebAuthn = prov.webauthn === true || prov.webauthn?.enabled === true || prov?.mfa?.includes?.('webauthn');
    const hasGoogle = !!prov.google || !!prov['oauth2-google'] || prov?.social?.some?.((s: any) => s.id === 'google');

    return {
      'mfa.totp': {
        enabled: !!hasTotp,
        property: 'tsk.auth.providers.mfa.totp.enabled',
        hint: 'Time-based One-Time Passwords (authenticator apps)'
      },
      'mfa.sms': {
        enabled: !!hasSms,
        property: 'tsk.auth.providers.mfa.sms.enabled',
        hint: 'SMS one-time codes (requires application-provided SMS sender)'
      },
      'mfa.email': {
        enabled: !!hasEmailMfa,
        property: 'tsk.auth.providers.mfa.email.enabled',
        hint: 'Email factor authentication (requires configured mail sender)'
      },
      'mfa.webauthn': {
        enabled: !!hasWebAuthn,
        property: 'tsk.auth.providers.mfa.webauthn.enabled',
        hint: 'WebAuthn hardware keys & passkeys (requires rp-id and origin config)'
      },
      'oauth.google': {
        enabled: !!hasGoogle,
        property: 'IDP_GOOGLE_CLIENT_ID / IDP_GOOGLE_CLIENT_SECRET',
        hint: 'Google OAuth2 social sign-in'
      },
      'mail': {
        enabled: this.mailEnabled(),
        property: 'spring.mail.host',
        hint: 'Mail delivery service (routes answer 503 when not configured)'
      },
      'admin': {
        enabled: isAdmin,
        property: 'Role: OWNER or ADMIN',
        hint: 'Requires administrator authority'
      },
      'policy': {
        enabled: !!meta || isAdmin,
        property: 'tsk.auth.authorization.policies.enabled',
        hint: 'ABAC Policy Admin and Simulation engine'
      }
    };
  });

  async probeSystem(): Promise<void> {
    this.loading.set(true);
    try {
      await Promise.allSettled([
        // 1. Probe /v1/auth/providers
        (async () => {
          try {
            const provRes = await firstValueFrom(this.http.get<any>('/v1/auth/providers'));
            this.providers.set(provRes);
          } catch {}
        })(),

        // 2. Probe user factors if logged in
        (async () => {
          const current = this.authStore.user();
          if (current?.userId) {
            try {
              const factors = await firstValueFrom(this.http.get<any[]>(`/v1/auth/accounts/${current.userId}/factors`));
              this.userFactors.set(Array.isArray(factors) ? factors : []);
            } catch {
              this.userFactors.set([]);
            }
          }
        })(),

        // 3. Probe admin metadata if administrator
        (async () => {
          if (this.authStore.hasRole('OWNER') || this.authStore.hasRole('ADMIN')) {
            try {
              const meta = await firstValueFrom(this.http.get<any>('/v1/auth/admin/metadata'));
              this.adminMetadata.set(meta);
            } catch {
              this.adminMetadata.set(null);
            }
          }
        })(),

        // 4. Probe authorization resource types
        (async () => {
          try {
            const resTypes = await firstValueFrom(this.http.get<string[]>('/v1/auth/authorization/resources'));
            this.resourceTypes.set(Array.isArray(resTypes) ? resTypes : []);
          } catch {
            this.resourceTypes.set([]);
          }
        })()
      ]);

      this.lastProbed.set(new Date());
    } finally {
      this.loading.set(false);
    }
  }

  isCapabilityEnabled(key: string): boolean {
    const caps = this.capabilities();
    return caps[key] ? caps[key].enabled : true;
  }

  getGatingInfo(key: string): GatingInfo {
    const caps = this.capabilities();
    return caps[key] || {
      enabled: false,
      property: `Capability: ${key}`,
      hint: 'Feature not enabled in current environment'
    };
  }

  setMailStatus(available: boolean): void {
    this.mailEnabled.set(available);
  }
}
