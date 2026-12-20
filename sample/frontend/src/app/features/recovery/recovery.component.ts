import { Component, inject, signal, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { RouterModule, ActivatedRoute, Router } from '@angular/router';
import { ApiService } from '../../core/api.service';
import { NotifyService } from '../../core/notify.service';

@Component({
  selector: 'app-recovery',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule],
  template: `
<div class="page-container">
  <h2>Recovery &amp; verification</h2>

  <!-- R3: Behavior notes -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>R3 — Library behavior notes</strong></div>
    <div class="card-body" style="font-size:.875rem">
      <ul style="margin:0;padding-left:1.25rem;line-height:1.8">
        <li>The reply to a recovery or verification request is <strong>always the same</strong> regardless of whether the email exists — no account enumeration.</li>
        <li>A successful password reset <strong>ends all existing sessions</strong>.</li>
        <li><strong>503</strong> means no mail sender is configured. Install and configure <code>auth-mailer</code>.</li>
        <li>Tokens are single-use. Once confirmed the link is invalidated.</li>
      </ul>
    </div>
  </div>

  <!-- R1: Forgot password -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>R1 — Forgot password</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">POST /v1/auth/recoveries</p>
      @if (!resetToken()) {
        <form (ngSubmit)="requestRecovery()">
          <div class="form-group">
            <label>Your email</label>
            <input type="email" [(ngModel)]="recoveryEmail" name="email" class="form-control" placeholder="you@example.com" />
          </div>
          <button type="submit" class="btn btn-primary" [disabled]="busy()">Request password reset</button>
        </form>
      } @else {
        <p style="font-size:.875rem;color:#22c55e;margin-bottom:1rem">
          A reset link was emailed (or the token is in the server log if mail is not configured).<br/>
          The link opens this page with <code>?token=…</code> in the URL. Paste the token below:
        </p>
        <form (ngSubmit)="confirmRecovery()">
          <div class="form-group">
            <label>Token (from email link)</label>
            <input type="text" [(ngModel)]="resetToken" name="token" class="form-control" placeholder="Paste token here" />
          </div>
          <div class="form-group">
            <label>New password</label>
            <input type="password" [(ngModel)]="newPassword" name="pw" class="form-control" autocomplete="new-password" />
          </div>
          <button type="submit" class="btn btn-primary" [disabled]="busy()">Reset password</button>
          <button type="button" class="btn btn-secondary" style="margin-left:.5rem" (click)="resetToken.set('')">Back</button>
        </form>
      }
    </div>
  </div>

  <!-- R2: Email verification -->
  <div class="card">
    <div class="card-header"><strong>R2 — Email verification</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">POST /v1/auth/verifications</p>
      @if (!verifyToken()) {
        <form (ngSubmit)="requestVerification()">
          <div class="form-group">
            <label>Email to verify</label>
            <input type="email" [(ngModel)]="verifyEmail" name="vemail" class="form-control" />
          </div>
          <button type="submit" class="btn btn-primary" [disabled]="busy()">Send verification email</button>
        </form>
      } @else {
        <form (ngSubmit)="confirmVerification()">
          <div class="form-group">
            <label>Verification token</label>
            <input type="text" [(ngModel)]="verifyToken" name="vtoken" class="form-control" placeholder="Paste token here" />
          </div>
          <div class="form-group">
            <label>Email</label>
            <input type="email" [(ngModel)]="verifyEmail" name="vemail2" class="form-control" />
          </div>
          <button type="submit" class="btn btn-primary" [disabled]="busy()">Confirm verification</button>
          <button type="button" class="btn btn-secondary" style="margin-left:.5rem" (click)="verifyToken.set('')">Back</button>
        </form>
      }
    </div>
  </div>
</div>
  `,
})
export class RecoveryComponent implements OnInit {
  private api = inject(ApiService);
  private notify = inject(NotifyService);
  private route = inject(ActivatedRoute);

  busy = signal(false);
  recoveryEmail = '';
  resetToken = signal('');
  newPassword = '';
  verifyEmail = '';
  verifyToken = signal('');

  ngOnInit() {
    // Read token from query string — never log or expose it beyond using it once
    const tok = this.route.snapshot.queryParamMap.get('token');
    const type = this.route.snapshot.queryParamMap.get('type');
    if (tok && type === 'reset') this.resetToken.set(tok);
    if (tok && type === 'verify') this.verifyToken.set(tok);
  }

  async requestRecovery() {
    if (!this.recoveryEmail) return;
    this.busy.set(true);
    try {
      await this.api.post('/v1/auth/recoveries', { email: this.recoveryEmail });
      this.notify.toast('If an account exists, a reset email was sent.', 'info');
      this.resetToken.set('pending'); // show the token form
    } catch (err: any) {
      if (err?.status === 503) {
        this.notify.toast('503 — No mail sender configured. The token may appear in the server log.', 'warning');
        this.resetToken.set('pending');
      } else {
        this.notify.showApiError(err, 'Recovery request failed');
      }
    } finally {
      this.busy.set(false);
    }
  }

  async confirmRecovery() {
    if (!this.resetToken() || !this.newPassword) return;
    this.busy.set(true);
    try {
      await this.api.post('/v1/auth/recoveries/confirmations', { token: this.resetToken(), newPassword: this.newPassword });
      this.notify.toast('Password reset! All sessions ended. Please sign in again.', 'success');
      this.resetToken.set('');
      this.newPassword = '';
    } catch (err: any) {
      this.notify.showApiError(err, 'Password reset failed');
    } finally {
      this.busy.set(false);
    }
  }

  async requestVerification() {
    if (!this.verifyEmail) return;
    this.busy.set(true);
    try {
      await this.api.post('/v1/auth/verifications', { email: this.verifyEmail });
      this.notify.toast('Verification email sent (or in server log if mail not configured).', 'info');
      this.verifyToken.set('pending');
    } catch (err: any) {
      if (err?.status === 503) {
        this.notify.toast('503 — No mail sender configured.', 'warning');
        this.verifyToken.set('pending');
      } else {
        this.notify.showApiError(err, 'Verification request failed');
      }
    } finally {
      this.busy.set(false);
    }
  }

  async confirmVerification() {
    if (!this.verifyToken() || !this.verifyEmail) return;
    this.busy.set(true);
    try {
      await this.api.post('/v1/auth/verifications/confirmations', { token: this.verifyToken(), email: this.verifyEmail });
      this.notify.toast('Email verified!', 'success');
      this.verifyToken.set('');
    } catch (err: any) {
      this.notify.showApiError(err, 'Verification failed');
    } finally {
      this.busy.set(false);
    }
  }
}
