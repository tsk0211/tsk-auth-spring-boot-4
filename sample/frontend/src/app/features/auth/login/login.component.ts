import { Component, inject, signal, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Router, RouterModule } from '@angular/router';
import { ApiService } from '../../../core/api.service';
import { NotifyService } from '../../../core/notify.service';
import { AuthStore } from '../../../core/auth.store';
import { decodeJwt } from '../../../core/jwt.util';

type WizardStep = 'identifier' | 'method' | 'credential' | 'factor-choose' | 'factor-challenge' | 'factor-code' | 'done';

@Component({
  selector: 'app-login',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule],
  template: `
<div class="page-container">
  <div class="card" style="max-width:460px;margin:2rem auto;">
    <div class="card-header">
      <h2 style="margin:0">Sign in</h2>
      <p style="margin:.25rem 0 0;color:var(--text-muted);font-size:.875rem">
        POST /v1/auth/sessions — step {{ stepIndex() }}/{{ totalSteps() }}
      </p>
    </div>
    <div class="card-body">

      <!-- Step: identifier -->
      @if (step() === 'identifier') {
        <form (ngSubmit)="submitIdentifier()">
          <div class="form-group">
            <label>Email or username</label>
            <input type="text" [(ngModel)]="form.loginId" name="loginId" required class="form-control"
              placeholder="you@example.com" autofocus autocomplete="username" />
          </div>
          @for (p of socialProviders(); track p.id) {
            <div style="margin-bottom:.5rem">
              <a [href]="'/oauth2/authorization/' + p.id" class="btn btn-secondary" style="width:100%">
                Continue with {{ p.name || p.id }}
              </a>
            </div>
          }
          <button type="submit" class="btn btn-primary" style="width:100%;margin-top:.5rem" [disabled]="busy()">
            Continue
          </button>
          <p style="text-align:center;margin-top:1rem;font-size:.875rem">
            No account? <a routerLink="/auth/signup">Sign up</a>
          </p>
        </form>
      }

      <!-- Step: method (password / PIN) -->
      @if (step() === 'method') {
        <form (ngSubmit)="submitCredential()">
          <p style="color:var(--text-muted);font-size:.875rem;margin-bottom:1rem">
            Signing in as <strong>{{ form.loginId }}</strong>
          </p>
          <div class="form-group">
            <label>{{ form.method === 'PASSWORD' ? 'Password' : 'PIN' }}</label>
            <input type="password" [(ngModel)]="form.credential" name="credential" required class="form-control"
              [placeholder]="form.method === 'PASSWORD' ? 'Your password' : 'Your PIN'" autocomplete="current-password" />
          </div>
          @if (methods().length > 1) {
            <div class="form-group">
              <label>Method</label>
              <select [(ngModel)]="form.method" name="method" class="form-control">
                @for (m of methods(); track m) {
                  <option [value]="m">{{ m }}</option>
                }
              </select>
            </div>
          }
          <div class="form-group" style="display:flex;align-items:center;gap:.5rem">
            <input type="checkbox" [(ngModel)]="form.rememberMe" name="rememberMe" id="remember" />
            <label for="remember" style="margin:0">Remember me (longer refresh token lifetime)</label>
          </div>
          @if (error()) {
            <div class="alert alert-error">{{ error() }}</div>
          }
          <button type="submit" class="btn btn-primary" style="width:100%" [disabled]="busy()">
            {{ busy() ? 'Signing in…' : 'Sign in' }}
          </button>
          <button type="button" class="btn btn-secondary" style="width:100%;margin-top:.5rem" (click)="back()">← Back</button>
        </form>
      }

      <!-- Step: choose second factor -->
      @if (step() === 'factor-choose') {
        <div>
          <p style="margin-bottom:1rem">Choose your second factor:</p>
          @for (f of availableFactors(); track f.factorId) {
            <button class="btn btn-secondary" style="display:block;width:100%;margin-bottom:.5rem;text-align:left"
              (click)="selectFactor(f)" [disabled]="busy()">
              {{ f.type }} — {{ f.label || f.factorId }}
            </button>
          }
          @if (error()) { <div class="alert alert-error">{{ error() }}</div> }
        </div>
      }

      <!-- Step: factor code entry -->
      @if (step() === 'factor-code') {
        <div>
          <p style="margin-bottom:.5rem;color:var(--text-muted);font-size:.875rem">
            Factor: <strong>{{ selectedFactor()?.type }}</strong>
          </p>
          @if (selectedFactor()?.type === 'TOTP') {
            <p style="font-size:.875rem">Open your authenticator app and enter the 6-digit code.</p>
          } @else if (selectedFactor()?.type === 'SMS' || selectedFactor()?.type === 'EMAIL') {
            <p style="font-size:.875rem">A code was sent. Check the server log if mail is not configured.</p>
          }
          <form (ngSubmit)="submitFactorCode()">
            <div class="form-group">
              <label>Code</label>
              <input type="text" [(ngModel)]="form.factorCode" name="factorCode" required class="form-control"
                placeholder="6-digit code" maxlength="8" inputmode="numeric" autofocus autocomplete="one-time-code" />
            </div>
            @if (error()) { <div class="alert alert-error">{{ error() }}</div> }
            <button type="submit" class="btn btn-primary" style="width:100%" [disabled]="busy()">Verify</button>
            <button type="button" class="btn btn-secondary" style="width:100%;margin-top:.5rem" (click)="goToFactorChoose()">← Back</button>
          </form>
        </div>
      }

      <!-- Step: done -->
      @if (step() === 'done') {
        <div style="text-align:center">
          <div style="font-size:3rem;margin-bottom:1rem">✓</div>
          <h3>Signed in!</h3>
          <p style="color:var(--text-muted)">Token expires in {{ remainingLabel() }}</p>
          <a routerLink="/" class="btn btn-primary" style="display:inline-block;margin-top:1rem">Go to dashboard</a>
        </div>
      }

    </div>
  </div>
</div>
  `,
})
export class LoginComponent implements OnInit {
  private api = inject(ApiService);
  private notify = inject(NotifyService);
  private store = inject(AuthStore);
  private router = inject(Router);

  step = signal<WizardStep>('identifier');
  busy = signal(false);
  error = signal('');
  methods = signal<string[]>(['PASSWORD']);
  availableFactors = signal<any[]>([]);
  selectedFactor = signal<any>(null);
  socialProviders = signal<any[]>([]);
  loginId = signal('');          // pending login id from the server

  form = { loginId: '', method: 'PASSWORD', credential: '', rememberMe: false, factorCode: '' };

  stepIndex = () => ['identifier','method','factor-choose','factor-code','done'].indexOf(this.step()) + 1;
  totalSteps = () => 5;

  remainingLabel() {
    const s = this.store.remainingSeconds();
    if (!s) return '—';
    const m = Math.floor(s / 60);
    return m > 0 ? `${m}m ${s % 60}s` : `${s}s`;
  }

  async ngOnInit() {
    try {
      const res = await this.api.get<any[]>('/v1/auth/providers');
      const all = res.body ?? [];
      this.socialProviders.set(all.filter((p: any) => p.type === 'OAUTH2' || p.type === 'OIDC'));
    } catch { /* ignore */ }
  }

  back() {
    this.error.set('');
    this.step.set('identifier');
  }

  goToFactorChoose() {
    this.error.set('');
    this.step.set('factor-choose');
  }

  async submitIdentifier() {
    if (!this.form.loginId.trim()) return;
    this.error.set('');
    this.step.set('method');
  }

  async submitCredential() {
    if (!this.form.credential) return;
    this.error.set('');
    this.busy.set(true);
    const body: any = {
      loginId: this.form.loginId,
      method: this.form.method,
      credential: this.form.credential,
      rememberMe: this.form.rememberMe,
    };
    try {
      const res = await this.api.post<any>('/v1/auth/sessions', body);
      const data = res.body;
      if (data?.status === 'PENDING') {
        // second factor required
        this.loginId.set(data.loginId);
        this.store.setPendingLogin(data.loginId, this.form.loginId);
        // load factors
        await this.loadFactors(data.loginId);
        this.step.set('factor-choose');
      } else if (data?.accessToken) {
        this.completeLogin(data);
      }
    } catch (err: any) {
      const msg = err?.error?.message || err?.error?.error || 'Invalid credentials.';
      this.error.set(msg);
    } finally {
      this.busy.set(false);
    }
  }

  private async loadFactors(pendingLoginId: string) {
    try {
      const res = await this.api.get<any[]>(`/v1/auth/sessions/${encodeURIComponent(pendingLoginId)}/factors`);
      this.availableFactors.set(res.body ?? []);
    } catch {
      this.availableFactors.set([]);
    }
  }

  async selectFactor(factor: any) {
    this.selectedFactor.set(factor);
    this.form.factorCode = '';
    this.error.set('');
    // For SMS/EMAIL: trigger a challenge first
    if (factor.type === 'SMS' || factor.type === 'EMAIL') {
      this.busy.set(true);
      try {
        await this.api.post(`/v1/auth/sessions/${encodeURIComponent(this.loginId())}/challenges`, { factorId: factor.factorId });
        await this.notify.toast('Code sent — check server log if mail/SMS is not configured.', 'info');
      } catch (err: any) {
        this.notify.showApiError(err, 'Could not send challenge');
      } finally {
        this.busy.set(false);
      }
    }
    this.step.set('factor-code');
  }

  async submitFactorCode() {
    if (!this.form.factorCode.trim()) return;
    this.error.set('');
    this.busy.set(true);
    const body: any = {
      factorId: this.selectedFactor()?.factorId,
      code: this.form.factorCode,
    };
    try {
      const res = await this.api.post<any>(`/v1/auth/sessions/${encodeURIComponent(this.loginId())}/factors`, body);
      const data = res.body;
      if (data?.accessToken) {
        this.completeLogin(data);
      } else if (data?.status === 'PENDING') {
        // poll once
        await this.pollSession();
      }
    } catch (err: any) {
      const msg = err?.error?.message || 'Invalid code.';
      this.error.set(msg);
    } finally {
      this.busy.set(false);
    }
  }

  private async pollSession() {
    try {
      const res = await this.api.get<any>(`/v1/auth/sessions/${encodeURIComponent(this.loginId())}`);
      const data = res.body;
      if (data?.accessToken) this.completeLogin(data);
      else this.error.set('Login still pending. Try again.');
    } catch (err: any) {
      this.error.set(err?.error?.message || 'Poll failed.');
    }
  }

  private completeLogin(data: any) {
    this.store.setAccessToken(data.accessToken);
    if (data.sessionId) this.store.setSessionId(data.sessionId);
    const decoded = decodeJwt(data.accessToken);
    if (decoded) this.store.setUser({ sub: decoded.payload.sub || decoded.payload.userId, email: decoded.payload.email ?? this.form.loginId });
    this.store.setPendingLogin(null, null);
    this.step.set('done');
    this.notify.toast('Signed in successfully!', 'success');
  }
}
