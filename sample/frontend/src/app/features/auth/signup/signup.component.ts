import { Component, inject, signal, computed, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Router, RouterModule } from '@angular/router';
import { debounceTime, distinctUntilChanged, Subject } from 'rxjs';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ApiService } from '../../../core/api.service';
import { NotifyService } from '../../../core/notify.service';
import { AuthStore } from '../../../core/auth.store';
import { CapabilityService } from '../../../core/capability.service';

interface PasswordStrength { score: number; label: string; color: string; }

function scorePassword(pw: string): PasswordStrength {
  let score = 0;
  if (pw.length >= 8)  score++;
  if (pw.length >= 12) score++;
  if (/[A-Z]/.test(pw)) score++;
  if (/[0-9]/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  const labels = ['', 'Weak', 'Fair', 'Good', 'Strong', 'Very strong'];
  const colors = ['', '#ef4444', '#f97316', '#eab308', '#22c55e', '#16a34a'];
  return { score, label: labels[score] || 'Weak', color: colors[score] || '#ef4444' };
}

@Component({
  selector: 'app-signup',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule],
  template: `
<div class="page-container">
  <div class="card" style="max-width:480px;margin:2rem auto;">
    <div class="card-header">
      <h2 style="margin:0">Create account</h2>
      <p style="margin:.25rem 0 0;color:var(--text-muted);font-size:.875rem">
        POST /v1/auth/accounts
      </p>
    </div>
    <div class="card-body">
      @if (providers().length) {
        <div style="margin-bottom:1rem">
          <p style="font-size:.85rem;color:var(--text-muted);margin-bottom:.5rem">Or sign in with:</p>
          @for (p of socialProviders(); track p.id) {
            <a [href]="'/oauth2/authorization/' + p.id" class="btn btn-secondary" style="margin-right:.5rem;margin-bottom:.5rem">
              {{ p.name || p.id }}
            </a>
          }
        </div>
      }

      <form (ngSubmit)="submit()" #f="ngForm">
        <div class="form-group">
          <label>Email *</label>
          <input type="email" [(ngModel)]="form.email" name="email" required class="form-control"
            placeholder="you@example.com" autocomplete="email" />
        </div>
        <div class="form-group">
          <label>Password *</label>
          <input type="password" [(ngModel)]="form.password" name="password" required class="form-control"
            (input)="onPasswordInput()" placeholder="At least 8 characters" autocomplete="new-password" />
          @if (form.password) {
            <div style="margin-top:.25rem">
              <div style="height:4px;border-radius:2px;background:var(--border-color);overflow:hidden">
                <div [style.width]="(pwStrength().score/5*100)+'%'" [style.background]="pwStrength().color"
                  style="height:100%;transition:width .3s,background .3s"></div>
              </div>
              <span style="font-size:.75rem;" [style.color]="pwStrength().color">{{ pwStrength().label }}</span>
            </div>
          }
        </div>
        <div class="form-group">
          <label>Username</label>
          <input type="text" [(ngModel)]="form.username" name="username" class="form-control"
            (input)="onUsernameInput()" placeholder="Optional" autocomplete="username" />
          @if (usernameStatus() === 'checking') {
            <small style="color:var(--text-muted)">Checking availability…</small>
          } @else if (usernameStatus() === 'free') {
            <small style="color:#22c55e">✓ Available</small>
          } @else if (usernameStatus() === 'taken') {
            <small style="color:#ef4444">✗ Already taken</small>
          } @else if (usernameStatus() === 'rate-limited') {
            <small style="color:#f97316">Rate limited (429) — try a moment later</small>
          }
        </div>
        <div class="form-group">
          <label>Phone</label>
          <input type="tel" [(ngModel)]="form.phone" name="phone" class="form-control"
            placeholder="Optional, e.g. +14155551234" autocomplete="tel" />
        </div>

        @if (serverErrors().length) {
          <div class="alert alert-error">
            @for (e of serverErrors(); track e) { <div>{{ e }}</div> }
          </div>
        }

        <button type="submit" class="btn btn-primary" style="width:100%" [disabled]="busy()">
          {{ busy() ? 'Creating…' : 'Create account' }}
        </button>
      </form>
      <p style="margin-top:1rem;text-align:center;font-size:.875rem">
        Already have an account? <a routerLink="/auth/login">Sign in</a>
      </p>
    </div>
  </div>
</div>
  `,
})
export class SignupComponent implements OnInit {
  private api = inject(ApiService);
  private notify = inject(NotifyService);
  private store = inject(AuthStore);
  private router = inject(Router);
  private cap = inject(CapabilityService);

  form = { email: '', password: '', username: '', phone: '' };
  busy = signal(false);
  serverErrors = signal<string[]>([]);
  usernameStatus = signal<'idle'|'checking'|'free'|'taken'|'rate-limited'>('idle');
  providers = signal<any[]>([]);

  pwStrength = computed(() => scorePassword(this.form.password));
  socialProviders = computed(() => this.providers().filter((p: any) => p.type === 'OAUTH2' || p.type === 'OIDC'));

  private usernameCheck$ = new Subject<string>();

  constructor() {
    this.usernameCheck$.pipe(
      debounceTime(400),
      distinctUntilChanged(),
      takeUntilDestroyed(),
    ).subscribe(username => this.checkUsername(username));
  }

  async ngOnInit() {
    try {
      const res = await this.api.get<any[]>('/v1/auth/providers');
      this.providers.set(res.body ?? []);
    } catch { /* ignore */ }
  }

  onPasswordInput() { /* reactive via computed */ }
  onUsernameInput() {
    const u = this.form.username.trim();
    if (!u) { this.usernameStatus.set('idle'); return; }
    this.usernameStatus.set('checking');
    this.usernameCheck$.next(u);
  }

  private async checkUsername(username: string) {
    try {
      await this.api.get(`/v1/auth/usernames/${encodeURIComponent(username)}`);
      this.usernameStatus.set('free');
    } catch (err: any) {
      if (err?.status === 409 || err?.status === 422) this.usernameStatus.set('taken');
      else if (err?.status === 429) this.usernameStatus.set('rate-limited');
      else if (err?.status === 404) this.usernameStatus.set('free');
      else this.usernameStatus.set('idle');
    }
  }

  async submit() {
    this.serverErrors.set([]);
    if (!this.form.email || !this.form.password) {
      this.serverErrors.set(['Email and password are required.']);
      return;
    }
    this.busy.set(true);
    const body: any = { email: this.form.email, password: this.form.password };
    if (this.form.username.trim()) body.username = this.form.username.trim();
    if (this.form.phone.trim()) body.phone = this.form.phone.trim();
    try {
      const res = await this.api.post<any>('/v1/auth/accounts', body);
      await this.notify.toast('Account created! Please sign in.', 'success');
      this.router.navigate(['/auth/login']);
    } catch (err: any) {
      const errs: string[] = [];
      const body = err?.error;
      if (body?.errors) {
        for (const [k, v] of Object.entries(body.errors)) {
          errs.push(`${k}: ${v}`);
        }
      } else if (body?.message) {
        errs.push(body.message);
      } else {
        errs.push('Sign-up failed. Check the inspector for details.');
      }
      this.serverErrors.set(errs);
      this.notify.showApiError(err, 'Sign-up failed');
    } finally {
      this.busy.set(false);
    }
  }
}
