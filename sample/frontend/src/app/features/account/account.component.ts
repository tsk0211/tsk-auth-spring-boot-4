import { Component, inject, signal, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ApiService } from '../../core/api.service';
import { NotifyService } from '../../core/notify.service';
import { AuthStore } from '../../core/auth.store';
import { RouterModule } from '@angular/router';

@Component({
  selector: 'app-account',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule],
  template: `
<div class="page-container">
  <h2>Account center</h2>

  @if (!userId()) {
    <div class="card">
      <div class="card-body">
        <p>Please <a routerLink="/auth/login">sign in</a> to view your account.</p>
      </div>
    </div>
  } @else {

  <!-- C1: Dynamic profile -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header" style="display:flex;justify-content:space-between;align-items:center">
      <strong>C1 — Profile</strong>
      <button class="btn btn-secondary btn-sm" (click)="loadProfile()" [disabled]="busy()">↺ Reload</button>
    </div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">GET /v1/auth/accounts/{{ userId() }}</p>
      @if (loading()) {
        <p>Loading…</p>
      } @else if (profileRows().length) {
        <table class="data-table" style="width:100%">
          <thead><tr><th>Field</th><th>Value</th><th>Type</th></tr></thead>
          <tbody>
            @for (r of profileRows(); track r.key) {
              <tr>
                <td><strong>{{ r.key }}</strong></td>
                <td>{{ r.display }}</td>
                <td style="font-size:.75rem;color:var(--text-muted)">{{ r.type }}</td>
              </tr>
            }
          </tbody>
        </table>
        <p style="font-size:.8rem;color:var(--text-muted);margin-top:.75rem">
          ⚠️ Fields marked @Sensitive in the library (password hash, PIN hash, etc.) are never returned — they are omitted, not masked.
        </p>
      } @else {
        <p style="color:var(--text-muted)">No profile data loaded yet.</p>
      }
    </div>
  </div>

  <!-- C2: Edit profile -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>C2 — Edit profile (PATCH)</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">PATCH /v1/auth/accounts/{{ userId() }}</p>
      <form (ngSubmit)="patchProfile()">
        <div class="form-group">
          <label>Username</label>
          <input type="text" [(ngModel)]="editForm.username" name="username" class="form-control" placeholder="Leave blank to clear" />
        </div>
        <div class="form-group">
          <label>Phone</label>
          <input type="tel" [(ngModel)]="editForm.phone" name="phone" class="form-control" placeholder="Leave blank to clear" />
        </div>
        @if (patchErrors().length) {
          <div class="alert alert-error">@for (e of patchErrors(); track e) { <div>{{ e }}</div> }</div>
        }
        <button type="submit" class="btn btn-primary" [disabled]="busy()">Save changes</button>
      </form>
    </div>
  </div>

  <!-- C3: Password / PIN / Credentials -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>C3 — Credentials</strong></div>
    <div class="card-body">
      <!-- Change password -->
      <h4 style="margin-bottom:.5rem">Change password</h4>
      <form (ngSubmit)="changePassword()" style="margin-bottom:1.5rem">
        <div class="form-group">
          <label>Current password</label>
          <input type="password" [(ngModel)]="pwForm.current" name="currentPw" class="form-control" autocomplete="current-password" />
        </div>
        <div class="form-group">
          <label>New password</label>
          <input type="password" [(ngModel)]="pwForm.newPw" name="newPw" class="form-control" autocomplete="new-password" />
        </div>
        <button type="submit" class="btn btn-secondary" [disabled]="busy()">Change password</button>
      </form>

      <!-- Change PIN -->
      <h4 style="margin-bottom:.5rem">Change PIN</h4>
      <form (ngSubmit)="changePin()" style="margin-bottom:1.5rem">
        <div class="form-group">
          <label>New PIN</label>
          <input type="password" [(ngModel)]="pinForm.pin" name="pin" class="form-control" placeholder="Numeric PIN" inputmode="numeric" />
        </div>
        <button type="submit" class="btn btn-secondary" [disabled]="busy()">Set PIN</button>
      </form>

      <!-- Credentials list -->
      <h4 style="margin-bottom:.5rem">Credentials (passkeys)</h4>
      <button class="btn btn-secondary btn-sm" (click)="loadCredentials()" [disabled]="busy()" style="margin-bottom:.5rem">Load credentials</button>
      @if (credentials().length) {
        <table class="data-table" style="width:100%">
          <thead><tr><th>ID</th><th>Name</th><th>Type</th></tr></thead>
          <tbody>
            @for (c of credentials(); track c.credentialId) {
              <tr>
                <td><code>{{ c.credentialId | slice:0:12 }}…</code></td>
                <td>{{ c.name || '—' }}</td>
                <td>{{ c.type || '—' }}</td>
              </tr>
            }
          </tbody>
        </table>
      } @else if (credentialsLoaded()) {
        <p style="color:var(--text-muted);font-size:.875rem">No credentials yet.</p>
      }
    </div>
  </div>

  <!-- C4: Change email -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>C4 — Change email</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">PUT /v1/auth/accounts/{{ userId() }}/email — requires mail sender; returns 503 if not configured</p>
      <form (ngSubmit)="changeEmail()">
        <div class="form-group">
          <label>New email</label>
          <input type="email" [(ngModel)]="emailForm.email" name="newEmail" class="form-control" />
        </div>
        <button type="submit" class="btn btn-secondary" [disabled]="busy()">Change email</button>
      </form>
    </div>
  </div>

  <!-- C5: Delete account -->
  <div class="card" style="border-color:#ef4444">
    <div class="card-header" style="background:rgba(239,68,68,.1)"><strong>C5 — Delete account</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">DELETE /v1/auth/accounts/{{ userId() }} — soft delete, login will fail afterwards</p>
      <button class="btn btn-danger" (click)="deleteAccount()" [disabled]="busy()">Delete my account</button>
    </div>
  </div>

  } <!-- end if userId -->
</div>
  `,
})
export class AccountComponent implements OnInit {
  private api = inject(ApiService);
  private notify = inject(NotifyService);
  private store = inject(AuthStore);

  busy = signal(false);
  loading = signal(false);
  profileRows = signal<{ key: string; display: string; type: string }[]>([]);
  patchErrors = signal<string[]>([]);
  credentials = signal<any[]>([]);
  credentialsLoaded = signal(false);

  editForm = { username: '', phone: '' };
  pwForm = { current: '', newPw: '' };
  pinForm = { pin: '' };
  emailForm = { email: '' };

  userId = () => this.store.user()?.userId ?? null;

  get uid() { return this.store.user()?.userId; }

  async ngOnInit() {
    if (this.store.user()?.userId) await this.loadProfile();
  }

  async loadProfile() {
    const uid = this.store.user()?.userId;
    if (!uid) return;
    this.loading.set(true);
    try {
      const res = await this.api.get<any>(`/v1/auth/accounts/${uid}`);
      const data = res.body ?? {};
      const known = ['id', 'email', 'username', 'phone', 'status', 'createdAt', 'updatedAt', 'roles'];
      const rows: { key: string; display: string; type: string }[] = [];
      // Known fields first
      for (const k of known) {
        if (k in data) rows.push({ key: k, display: this.fmt(data[k]), type: this.typeOf(data[k]) });
      }
      // Custom fields
      for (const k of Object.keys(data)) {
        if (!known.includes(k)) rows.push({ key: k, display: this.fmt(data[k]), type: this.typeOf(data[k]) });
      }
      this.profileRows.set(rows);
    } catch (err: any) {
      this.notify.showApiError(err, 'Could not load profile');
    } finally {
      this.loading.set(false);
    }
  }

  private fmt(v: any): string {
    if (v === null || v === undefined) return '—';
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (Array.isArray(v)) return v.join(', ');
    if (typeof v === 'object') return JSON.stringify(v);
    return String(v);
  }

  private typeOf(v: any): string {
    if (v === null) return 'null';
    if (Array.isArray(v)) return 'array';
    if (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}/.test(v)) return 'date';
    return typeof v;
  }

  async patchProfile() {
    const uid = this.store.user()?.userId;
    if (!uid) return;
    this.patchErrors.set([]);
    const patch: any = {};
    if (this.editForm.username !== '') patch.username = this.editForm.username || null;
    if (this.editForm.phone !== '') patch.phone = this.editForm.phone || null;
    if (!Object.keys(patch).length) { this.notify.toast('No changes', 'info'); return; }
    this.busy.set(true);
    try {
      await this.api.patch(`/v1/auth/accounts/${uid}`, patch);
      this.notify.toast('Profile updated!', 'success');
      await this.loadProfile();
    } catch (err: any) {
      const errs: string[] = [];
      if (err?.error?.errors) {
        for (const [k, v] of Object.entries(err.error.errors)) errs.push(`${k}: ${v}`);
      } else {
        errs.push(err?.error?.message || 'Update failed');
      }
      this.patchErrors.set(errs);
    } finally {
      this.busy.set(false);
    }
  }

  async changePassword() {
    const uid = this.store.user()?.userId;
    if (!uid || !this.pwForm.current || !this.pwForm.newPw) return;
    this.busy.set(true);
    try {
      await this.api.put(`/v1/auth/accounts/${uid}/password`, { currentPassword: this.pwForm.current, newPassword: this.pwForm.newPw });
      this.notify.toast('Password changed!', 'success');
      this.pwForm = { current: '', newPw: '' };
    } catch (err: any) {
      this.notify.showApiError(err, 'Password change failed');
    } finally {
      this.busy.set(false);
    }
  }

  async changePin() {
    const uid = this.store.user()?.userId;
    if (!uid || !this.pinForm.pin) return;
    this.busy.set(true);
    try {
      await this.api.put(`/v1/auth/accounts/${uid}/pin`, { pin: this.pinForm.pin });
      this.notify.toast('PIN set!', 'success');
      this.pinForm.pin = '';
    } catch (err: any) {
      this.notify.showApiError(err, 'PIN change failed');
    } finally {
      this.busy.set(false);
    }
  }

  async loadCredentials() {
    const uid = this.store.user()?.userId;
    if (!uid) return;
    this.busy.set(true);
    try {
      const res = await this.api.get<any[]>(`/v1/auth/accounts/${uid}/credentials`);
      this.credentials.set(res.body ?? []);
      this.credentialsLoaded.set(true);
    } catch (err: any) {
      this.notify.showApiError(err, 'Could not load credentials');
    } finally {
      this.busy.set(false);
    }
  }

  async changeEmail() {
    const uid = this.store.user()?.userId;
    if (!uid || !this.emailForm.email) return;
    this.busy.set(true);
    try {
      await this.api.put(`/v1/auth/accounts/${uid}/email`, { email: this.emailForm.email });
      this.notify.toast('Email change initiated! Check your inbox.', 'success');
    } catch (err: any) {
      if (err?.status === 503) {
        this.notify.toast('503 — No mail sender configured. Set up auth-mailer to use this feature.', 'warning');
      } else {
        this.notify.showApiError(err, 'Email change failed');
      }
    } finally {
      this.busy.set(false);
    }
  }

  async deleteAccount() {
    const uid = this.store.user()?.userId;
    if (!uid) return;
    const ok = await this.notify.confirm(
      'Delete your account? This is a soft delete — you will no longer be able to sign in. This cannot be undone from the UI.'
    );
    if (!ok) return;
    this.busy.set(true);
    try {
      await this.api.delete(`/v1/auth/accounts/${uid}`);
      this.store.clearSession();
      this.notify.toast('Account deleted. You are now signed out.', 'info');
    } catch (err: any) {
      this.notify.showApiError(err, 'Delete failed');
    } finally {
      this.busy.set(false);
    }
  }
}
