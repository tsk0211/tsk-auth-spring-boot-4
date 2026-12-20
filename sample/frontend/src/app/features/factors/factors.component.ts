import { Component, inject, signal, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { RouterModule } from '@angular/router';
import { ApiService } from '../../core/api.service';
import { NotifyService } from '../../core/notify.service';
import { AuthStore } from '../../core/auth.store';

function base64urlToArrayBuffer(b64: string): ArrayBuffer {
  const s = b64.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}

function arrayBufferToBase64url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

@Component({
  selector: 'app-factors',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule],
  template: `
<div class="page-container">
  <h2>Second factors</h2>

  @if (!userId()) {
    <div class="card"><div class="card-body"><p>Please <a routerLink="/auth/login">sign in</a> first.</p></div></div>
  } @else {

  <!-- M1: Factor list -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header" style="display:flex;justify-content:space-between;align-items:center">
      <strong>M1 — Active factors</strong>
      <button class="btn btn-secondary btn-sm" (click)="loadFactors()" [disabled]="busy()">↺ Reload</button>
    </div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">GET /v1/auth/accounts/{{ userId() }}/factors</p>
      @if (factors().length) {
        <table class="data-table" style="width:100%">
          <thead><tr><th>Type</th><th>Label</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>
            @for (f of factors(); track f.factorId) {
              <tr>
                <td>{{ f.type }}</td>
                <td>{{ f.label || '—' }}</td>
                <td>{{ f.status }}</td>
                <td><button class="btn btn-danger btn-sm" (click)="removeFactor(f)" [disabled]="busy()">Remove</button></td>
              </tr>
            }
          </tbody>
        </table>
      } @else {
        <p style="color:var(--text-muted)">No factors enrolled yet.</p>
      }
    </div>
  </div>

  <!-- M2: TOTP enrollment -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>M2 — Enroll TOTP</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">POST /v1/auth/accounts/&#123;&#123; userId() &#125;&#125;/factors &#123;type:"TOTP"&#125;</p>
      <div class="form-group">
        <label>Label</label>
        <input type="text" [(ngModel)]="totpLabel" class="form-control" placeholder="My authenticator" />
      </div>
      @if (!pendingTotp()) {
        <button class="btn btn-primary" (click)="startTotp()" [disabled]="busy()">Start TOTP enrollment</button>
      } @else {
        <p style="font-size:.875rem;margin-bottom:.5rem">Scan this QR code or enter the secret in your authenticator app:</p>
        <div style="margin-bottom:.75rem">
          <canvas id="totp-qr" style="display:block;margin-bottom:.5rem"></canvas>
          <code style="word-break:break-all;font-size:.75rem">{{ pendingTotp()!.secret }}</code>
        </div>
        <button class="btn btn-primary" (click)="confirmTotp()" [disabled]="busy()">Enter code to confirm</button>
        <button class="btn btn-secondary" style="margin-left:.5rem" (click)="pendingTotp.set(null)">Cancel</button>
      }
    </div>
  </div>

  <!-- M3: SMS enrollment -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>M3 — Enroll SMS</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">POST /v1/auth/accounts/&#123;&#123; userId() &#125;&#125;/factors &#123;type:"SMS"&#125;</p>
      <p style="font-size:.8rem;color:var(--text-muted)">If no SMS provider is configured, the code appears in the server log.</p>
      <div class="form-group">
        <label>Phone number</label>
        <input type="tel" [(ngModel)]="smsPhone" class="form-control" placeholder="+14155551234" />
      </div>
      @if (!pendingSms()) {
        <button class="btn btn-primary" (click)="startSms()" [disabled]="busy()">Start SMS enrollment</button>
      } @else {
        <p style="font-size:.875rem">Code sent to {{ smsPhone }}. Check the server log if SMS is not configured.</p>
        <button class="btn btn-primary" (click)="confirmSms()" [disabled]="busy()">Enter confirmation code</button>
        <button class="btn btn-secondary" style="margin-left:.5rem" (click)="pendingSms.set(null)">Cancel</button>
      }
    </div>
  </div>

  <!-- M4: Email factor enrollment -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>M4 — Enroll Email factor</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">POST /v1/auth/accounts/&#123;&#123; userId() &#125;&#125;/factors &#123;type:"EMAIL"&#125; — requires mail sender</p>
      <div class="form-group">
        <label>Email address</label>
        <input type="email" [(ngModel)]="emailAddress" class="form-control" />
      </div>
      @if (!pendingEmail()) {
        <button class="btn btn-primary" (click)="startEmailFactor()" [disabled]="busy()">Start email factor enrollment</button>
      } @else {
        <p style="font-size:.875rem">Check your email. If mail is not configured, see the server log.</p>
        <button class="btn btn-primary" (click)="confirmEmailFactor()" [disabled]="busy()">Enter confirmation code</button>
        <button class="btn btn-secondary" style="margin-left:.5rem" (click)="pendingEmail.set(null)">Cancel</button>
      }
    </div>
  </div>

  <!-- M5: WebAuthn -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>M5 — WebAuthn / passkey</strong></div>
    <div class="card-body">
      @if (!webAuthnSupported()) {
        <div class="gated-banner">
          <strong>WebAuthn not supported in this browser</strong><br/>
          WebAuthn requires a modern browser with HTTPS or localhost.
        </div>
      } @else {
        <p style="font-size:.875rem;color:var(--text-muted)">
          POST /v1/auth/accounts/&#123;&#123; userId() &#125;&#125;/factors &#123;type:"WEBAUTHN"&#125;<br/>
          Requires: tsk.auth.webauthn.enabled=true, rp-id and origins configured for this origin.
        </p>
        <div class="form-group">
          <label>Credential name</label>
          <input type="text" [(ngModel)]="webAuthnLabel" class="form-control" placeholder="My security key" />
        </div>
        <button class="btn btn-primary" (click)="enrollWebAuthn()" [disabled]="busy()">Register security key / passkey</button>
        @if (webAuthnError()) {
          <div class="alert alert-error" style="margin-top:.75rem">{{ webAuthnError() }}</div>
        }
      }
    </div>
  </div>

  <!-- M7: Backup codes -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>M7 — Backup codes</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">GET /v1/auth/accounts/&#123;&#123; userId() &#125;&#125;/backupcodes</p>
      <div style="display:flex;gap:.5rem;flex-wrap:wrap">
        <button class="btn btn-secondary" (click)="loadBackupCodes()" [disabled]="busy()">View unused codes</button>
        <button class="btn btn-danger" (click)="regenBackupCodes()" [disabled]="busy()">Regenerate codes (step-up)</button>
      </div>
      @if (backupCodes().length) {
        <div style="margin-top:.75rem">
          <p style="font-size:.875rem;font-weight:600">Remaining unused codes: {{ backupCodes().length }}</p>
          <ul style="font-family:monospace;font-size:.875rem">
            @for (c of backupCodes(); track c) { <li>{{ c }}</li> }
          </ul>
        </div>
      }
    </div>
  </div>

  }
</div>
  `,
})
export class FactorsComponent implements OnInit {
  private api = inject(ApiService);
  private notify = inject(NotifyService);
  private store = inject(AuthStore);

  busy = signal(false);
  factors = signal<any[]>([]);
  pendingTotp = signal<{ factorId: string; secret: string; otpauth: string } | null>(null);
  pendingSms = signal<{ factorId: string } | null>(null);
  pendingEmail = signal<{ factorId: string } | null>(null);
  backupCodes = signal<string[]>([]);
  webAuthnError = signal('');
  webAuthnSupported = signal(typeof window !== 'undefined' && !!window.PublicKeyCredential);

  totpLabel = 'My authenticator';
  smsPhone = '';
  emailAddress = '';
  webAuthnLabel = 'My key';

  userId = () => this.store.user()?.userId ?? '';

  async ngOnInit() {
    if (this.store.user()?.userId) await this.loadFactors();
  }

  async loadFactors() {
    const uid = this.store.user()?.userId;
    if (!uid) return;
    this.busy.set(true);
    try {
      const res = await this.api.get<any[]>(`/v1/auth/accounts/${uid}/factors`);
      this.factors.set(res.body ?? []);
    } catch (err: any) {
      this.notify.showApiError(err, 'Could not load factors');
    } finally {
      this.busy.set(false);
    }
  }

  async startTotp() {
    const uid = this.store.user()?.userId;
    if (!uid) return;
    this.busy.set(true);
    try {
      const res = await this.api.post<any>(`/v1/auth/accounts/${uid}/factors`, { type: 'TOTP', label: this.totpLabel });
      const data = res.body;
      this.pendingTotp.set({ factorId: data.factorId, secret: data.secret ?? '', otpauth: data.otpauth ?? '' });
      if (data.otpauth) {
        // render QR code using qrcode package
        setTimeout(() => this.renderQr(data.otpauth), 50);
      }
    } catch (err: any) {
      this.notify.showApiError(err, 'TOTP start failed');
    } finally {
      this.busy.set(false);
    }
  }

  private async renderQr(uri: string) {
    try {
      const QRCode = await import('qrcode');
      const canvas = document.getElementById('totp-qr') as HTMLCanvasElement;
      if (canvas) await QRCode.toCanvas(canvas, uri, { width: 200 });
    } catch { /* qrcode not available */ }
  }

  async confirmTotp() {
    const pending = this.pendingTotp();
    const uid = this.store.user()?.userId;
    if (!pending || !uid) return;
    const code = await this.notify.codePrompt('Enter the 6-digit TOTP code from your authenticator:');
    if (!code) return;
    this.busy.set(true);
    try {
      const res = await this.api.patch<any>(`/v1/auth/accounts/${uid}/factors/${pending.factorId}`, { proof: code });
      const data = res.body;
      this.pendingTotp.set(null);
      if (data?.backupCodes?.length) {
        await this.notify.showCodes(data.backupCodes);
      }
      this.notify.toast('TOTP enrolled!', 'success');
      await this.loadFactors();
    } catch (err: any) {
      this.notify.showApiError(err, 'TOTP confirmation failed');
    } finally {
      this.busy.set(false);
    }
  }

  async startSms() {
    const uid = this.store.user()?.userId;
    if (!uid || !this.smsPhone) return;
    this.busy.set(true);
    try {
      const res = await this.api.post<any>(`/v1/auth/accounts/${uid}/factors`, { type: 'SMS', phone: this.smsPhone });
      this.pendingSms.set({ factorId: res.body.factorId });
    } catch (err: any) {
      this.notify.showApiError(err, 'SMS enrollment start failed');
    } finally {
      this.busy.set(false);
    }
  }

  async confirmSms() {
    const pending = this.pendingSms();
    const uid = this.store.user()?.userId;
    if (!pending || !uid) return;
    const code = await this.notify.codePrompt('Enter the SMS code (check server log if not configured):');
    if (!code) return;
    this.busy.set(true);
    try {
      await this.api.patch(`/v1/auth/accounts/${uid}/factors/${pending.factorId}`, { proof: code });
      this.pendingSms.set(null);
      this.notify.toast('SMS factor enrolled!', 'success');
      await this.loadFactors();
    } catch (err: any) {
      this.notify.showApiError(err, 'SMS confirmation failed');
    } finally {
      this.busy.set(false);
    }
  }

  async startEmailFactor() {
    const uid = this.store.user()?.userId;
    if (!uid || !this.emailAddress) return;
    this.busy.set(true);
    try {
      const res = await this.api.post<any>(`/v1/auth/accounts/${uid}/factors`, { type: 'EMAIL', address: this.emailAddress });
      this.pendingEmail.set({ factorId: res.body.factorId });
    } catch (err: any) {
      this.notify.showApiError(err, 'Email factor start failed');
    } finally {
      this.busy.set(false);
    }
  }

  async confirmEmailFactor() {
    const pending = this.pendingEmail();
    const uid = this.store.user()?.userId;
    if (!pending || !uid) return;
    const code = await this.notify.codePrompt('Enter the code from your email:');
    if (!code) return;
    this.busy.set(true);
    try {
      await this.api.patch(`/v1/auth/accounts/${uid}/factors/${pending.factorId}`, { proof: code });
      this.pendingEmail.set(null);
      this.notify.toast('Email factor enrolled!', 'success');
      await this.loadFactors();
    } catch (err: any) {
      this.notify.showApiError(err, 'Email factor confirmation failed');
    } finally {
      this.busy.set(false);
    }
  }

  async enrollWebAuthn() {
    const uid = this.store.user()?.userId;
    if (!uid) return;
    this.webAuthnError.set('');
    this.busy.set(true);
    try {
      // Start: get options from server
      const startRes = await this.api.post<any>(`/v1/auth/accounts/${uid}/factors`, { type: 'WEBAUTHN', label: this.webAuthnLabel });
      const opts = startRes.body;
      // Convert base64url fields to ArrayBuffer for the browser API
      const creationOpts: PublicKeyCredentialCreationOptions = {
        ...opts,
        challenge: base64urlToArrayBuffer(opts.challenge),
        user: { ...opts.user, id: base64urlToArrayBuffer(opts.user.id) },
        excludeCredentials: (opts.excludeCredentials ?? []).map((c: any) => ({ ...c, id: base64urlToArrayBuffer(c.id) })),
      };
      const cred = await navigator.credentials.create({ publicKey: creationOpts }) as PublicKeyCredential;
      const response = cred.response as AuthenticatorAttestationResponse;
      // Convert back to base64url for the server
      const proof = {
        id: cred.id,
        rawId: arrayBufferToBase64url(cred.rawId),
        type: cred.type,
        response: {
          attestationObject: arrayBufferToBase64url(response.attestationObject),
          clientDataJSON: arrayBufferToBase64url(response.clientDataJSON),
        },
      };
      await this.api.patch(`/v1/auth/accounts/${uid}/factors/${opts.factorId}`, { proof });
      this.notify.toast('Security key registered!', 'success');
      await this.loadFactors();
    } catch (err: any) {
      const msg = err?.message ?? err?.error?.message ?? 'WebAuthn enrollment failed';
      this.webAuthnError.set(msg);
      this.notify.showApiError(err, 'WebAuthn enrollment failed');
    } finally {
      this.busy.set(false);
    }
  }

  async removeFactor(factor: any) {
    const uid = this.store.user()?.userId;
    if (!uid) return;
    // M6: step-up
    let code: string | null = null;
    if (factor.type === 'SMS' || factor.type === 'EMAIL') {
      // Challenge first
      try {
        await this.api.post(`/v1/auth/accounts/${uid}/factors/${factor.factorId}/challenges`, {});
        await this.notify.toast('Challenge sent — check your device/log.', 'info');
      } catch { /* ignore */ }
    }
    code = await this.notify.codePrompt(`Enter step-up code to remove ${factor.type} factor (${factor.label || factor.factorId}):`);
    if (!code) return;
    this.busy.set(true);
    try {
      await this.api.delete(`/v1/auth/accounts/${uid}/factors/${factor.factorId}`, { headers: { 'X-Step-Up-Code': code } });
      this.notify.toast('Factor removed!', 'success');
      await this.loadFactors();
    } catch (err: any) {
      this.notify.showApiError(err, 'Remove factor failed');
    } finally {
      this.busy.set(false);
    }
  }

  async loadBackupCodes() {
    const uid = this.store.user()?.userId;
    if (!uid) return;
    this.busy.set(true);
    try {
      const res = await this.api.get<any>(`/v1/auth/accounts/${uid}/backupcodes`);
      this.backupCodes.set(res.body?.codes ?? res.body ?? []);
    } catch (err: any) {
      this.notify.showApiError(err, 'Could not load backup codes');
    } finally {
      this.busy.set(false);
    }
  }

  async regenBackupCodes() {
    const uid = this.store.user()?.userId;
    if (!uid) return;
    const code = await this.notify.codePrompt('Enter step-up code to regenerate backup codes:');
    if (!code) return;
    this.busy.set(true);
    try {
      const res = await this.api.post<any>(`/v1/auth/accounts/${uid}/backupcodes`, {}, { headers: { 'X-Step-Up-Code': code } });
      const codes = res.body?.codes ?? res.body ?? [];
      await this.notify.showCodes(codes);
      this.backupCodes.set(codes);
    } catch (err: any) {
      this.notify.showApiError(err, 'Backup code regen failed');
    } finally {
      this.busy.set(false);
    }
  }
}
