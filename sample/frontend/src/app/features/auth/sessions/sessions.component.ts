import { Component, inject, signal, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule } from '@angular/router';
import { ApiService } from '../../../core/api.service';
import { NotifyService } from '../../../core/notify.service';
import { AuthStore } from '../../../core/auth.store';
import { getCookie, getAllAccessibleCookies } from '../../../core/csrf.util';

@Component({
  selector: 'app-sessions',
  standalone: true,
  imports: [CommonModule, RouterModule],
  template: `
<div class="page-container">
  <h2>Sessions</h2>
  <p style="color:var(--text-muted);font-size:.875rem">GET/DELETE /v1/auth/sessions</p>

  <!-- Cookie inspector (A3) -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header" style="cursor:pointer" (click)="showCookies.set(!showCookies())">
      <strong>Browser cookies for this origin</strong>
      <span style="float:right">{{ showCookies() ? '▲' : '▼' }}</span>
    </div>
    @if (showCookies()) {
      <div class="card-body" style="font-size:.875rem">
        <table class="data-table" style="width:100%">
          <thead><tr><th>Name</th><th>Value</th><th>Note</th></tr></thead>
          <tbody>
            @for (c of visibleCookies(); track c.name) {
              <tr>
                <td><code>{{ c.name }}</code></td>
                <td><code style="word-break:break-all">{{ c.value }}</code></td>
                <td>{{ c.note }}</td>
              </tr>
            }
            <tr>
              <td><code>_rf</code></td>
              <td><em>HttpOnly — not readable by JS</em></td>
              <td>Refresh token — sent automatically by the browser on refresh requests</td>
            </tr>
          </tbody>
        </table>
        <p style="margin-top:.75rem;font-size:.8rem;color:var(--text-muted)">
          <strong>_rf</strong> is HttpOnly so JS cannot read it (XSS protection).
          <strong>XSRF-TOKEN</strong> is readable so Angular can put it in the X-XSRF-TOKEN request header.
          The server validates both on refresh, so an XSS attacker that steals the cookie cannot refresh without the CSRF token.
        </p>
      </div>
    }
  </div>

  <!-- Refresh demo (A4) -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>A4 — Refresh token</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">
        POST /v1/auth/sessions/&#123;sessionId&#125;/tokens — requires _rf cookie + X-XSRF-TOKEN header
      </p>
      <button class="btn btn-secondary" (click)="doRefresh()" [disabled]="busy() || !sessionId()">
        {{ busy() ? 'Refreshing…' : 'Refresh token' }}
      </button>
      @if (!sessionId()) {
        <p style="color:#f97316;font-size:.875rem;margin-top:.5rem">Sign in first to get a sessionId</p>
      }
      @if (refreshResult()) {
        <pre style="margin-top:.75rem;font-size:.75rem;overflow:auto;max-height:200px">{{ refreshResult() }}</pre>
      }
    </div>
  </div>

  <!-- Sessions list (A5) -->
  <div class="card">
    <div class="card-header" style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.5rem">
      <strong>A5 — Active sessions</strong>
      <div style="display:flex;gap:.5rem;flex-wrap:wrap">
        <button class="btn btn-secondary" (click)="loadSessions()" [disabled]="busy()">↺ Refresh list</button>
        <button class="btn btn-danger" (click)="revokeAll()" [disabled]="busy() || !sessions().length">Revoke all</button>
        <button class="btn btn-danger" (click)="revokeOthers()" [disabled]="busy() || sessions().length <= 1">Revoke others</button>
      </div>
    </div>
    <div class="card-body">
      @if (loading()) {
        <p style="color:var(--text-muted)">Loading sessions…</p>
      } @else if (!sessions().length) {
        <p style="color:var(--text-muted)">No sessions. <a routerLink="/auth/login">Sign in</a> first.</p>
      } @else {
        <table class="data-table" style="width:100%">
          <thead>
            <tr><th>Session ID</th><th>Created</th><th>Current</th><th>Action</th></tr>
          </thead>
          <tbody>
            @for (s of sessions(); track s.sessionId) {
              <tr [class.highlight]="s.sessionId === sessionId()">
                <td><code>{{ s.sessionId | slice:0:16 }}…</code></td>
                <td>{{ s.createdAt | date:'short' }}</td>
                <td>{{ s.sessionId === sessionId() ? '✓ this device' : '' }}</td>
                <td>
                  <button class="btn btn-danger btn-sm" (click)="revokeOne(s.sessionId)"
                    [disabled]="busy() || s.sessionId === sessionId()">
                    Revoke
                  </button>
                </td>
              </tr>
            }
          </tbody>
        </table>
      }
    </div>
  </div>

  <!-- Logout (A6) -->
  <div class="card" style="margin-top:1.5rem">
    <div class="card-header"><strong>A6 — Logout + token-after-logout demo</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">
        DELETE /v1/auth/sessions/current — revokes the session but the in-memory access token keeps working until expiry.
      </p>
      <div style="display:flex;gap:.5rem;flex-wrap:wrap">
        <button class="btn btn-danger" (click)="logout()" [disabled]="busy() || !sessionId()">Logout this device</button>
        <button class="btn btn-secondary" (click)="callProtectedAfterLogout()" [disabled]="busy()">
          Call /v1/auth/accounts/me after logout
        </button>
      </div>
      @if (logoutDemo()) {
        <div style="margin-top:1rem">
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:1rem">
            <div>
              <p style="font-size:.75rem;color:var(--text-muted);font-weight:600">Protected endpoint (old token)</p>
              <pre style="font-size:.75rem;overflow:auto;max-height:160px">{{ logoutDemo()!.protected }}</pre>
            </div>
            <div>
              <p style="font-size:.75rem;color:var(--text-muted);font-weight:600">Refresh (should be 401)</p>
              <pre style="font-size:.75rem;overflow:auto;max-height:160px">{{ logoutDemo()!.refresh }}</pre>
            </div>
          </div>
          <p style="font-size:.8rem;color:var(--text-muted);margin-top:.5rem">
            The access token is a stateless JWT — the server cannot invalidate it before expiry.
            Refresh is rejected because the session was deleted server-side.
          </p>
        </div>
      }
    </div>
  </div>
</div>
  `,
})
export class SessionsComponent implements OnInit {
  private api = inject(ApiService);
  private notify = inject(NotifyService);
  private store = inject(AuthStore);

  busy = signal(false);
  loading = signal(false);
  sessions = signal<any[]>([]);
  showCookies = signal(false);
  refreshResult = signal('');
  logoutDemo = signal<{ protected: string; refresh: string } | null>(null);
  visibleCookies = signal<{ name: string; value: string; note: string }[]>([]);

  sessionId = this.store.sessionId;

  ngOnInit() {
    this.buildVisibleCookies();
    if (this.sessionId()) this.loadSessions();
  }

  buildVisibleCookies() {
    const all = getAllAccessibleCookies();
    const result: { name: string; value: string; note: string }[] = [];
    for (const [name, value] of Object.entries(all)) {
      let note = '';
      if (name === '_sid') note = 'Session ID — readable (not sensitive alone)';
      else if (name === 'XSRF-TOKEN') note = 'CSRF token — Angular reads this and puts it in X-XSRF-TOKEN header';
      result.push({ name, value: value as string, note });
    }
    this.visibleCookies.set(result);
  }

  async loadSessions() {
    this.loading.set(true);
    try {
      const res = await this.api.get<any[]>('/v1/auth/sessions');
      this.sessions.set(res.body ?? []);
    } catch (err: any) {
      this.notify.showApiError(err, 'Could not load sessions');
    } finally {
      this.loading.set(false);
    }
  }

  async doRefresh() {
    if (!this.sessionId()) return;
    this.busy.set(true);
    this.refreshResult.set('');
    try {
      const res = await this.api.post<any>(`/v1/auth/sessions/${this.sessionId()}/tokens`, {});
      if (res.body?.accessToken) {
        this.store.setAccessToken(res.body.accessToken);
      }
      this.refreshResult.set(JSON.stringify(res.body, null, 2));
      this.notify.toast('Token refreshed!', 'success');
    } catch (err: any) {
      this.refreshResult.set(`ERROR ${err?.status}: ${JSON.stringify(err?.error, null, 2)}`);
      this.notify.showApiError(err, 'Refresh failed');
    } finally {
      this.busy.set(false);
    }
  }

  async revokeOne(sessionId: string) {
    const ok = await this.notify.confirm(`Revoke session ${sessionId.slice(0, 16)}…?`);
    if (!ok) return;
    this.busy.set(true);
    try {
      await this.api.delete(`/v1/auth/sessions/${sessionId}`);
      this.notify.toast('Session revoked', 'success');
      await this.loadSessions();
    } catch (err: any) {
      this.notify.showApiError(err, 'Revoke failed');
    } finally {
      this.busy.set(false);
    }
  }

  async revokeAll() {
    const ok = await this.notify.confirm('Revoke ALL sessions? You will be signed out on all devices.');
    if (!ok) return;
    this.busy.set(true);
    try {
      await this.api.delete('/v1/auth/sessions');
      this.store.clearSession();
      this.notify.toast('All sessions revoked', 'success');
      this.sessions.set([]);
    } catch (err: any) {
      this.notify.showApiError(err, 'Revoke all failed');
    } finally {
      this.busy.set(false);
    }
  }

  async revokeOthers() {
    const ok = await this.notify.confirm('Revoke all sessions except the current one?');
    if (!ok) return;
    this.busy.set(true);
    try {
      await this.api.delete(`/v1/auth/sessions?exclude=${this.sessionId()}`);
      this.notify.toast('Other sessions revoked', 'success');
      await this.loadSessions();
    } catch (err: any) {
      this.notify.showApiError(err, 'Revoke others failed');
    } finally {
      this.busy.set(false);
    }
  }

  async logout() {
    const ok = await this.notify.confirm('Log out of this device?');
    if (!ok) return;
    this.busy.set(true);
    try {
      await this.api.delete(`/v1/auth/sessions/${this.sessionId()}`);
      this.store.clearSession();
      this.notify.toast('Logged out. Access token still valid until expiry — use the demo below.', 'info');
      await this.loadSessions();
    } catch (err: any) {
      this.notify.showApiError(err, 'Logout failed');
    } finally {
      this.busy.set(false);
    }
  }

  async callProtectedAfterLogout() {
    this.busy.set(true);
    this.logoutDemo.set(null);
    const userId = this.store.user()?.userId;
    let protectedResult = '';
    let refreshResult = '';
    try {
      const res = await this.api.get(`/v1/auth/accounts/${userId ?? 'me'}`);
      protectedResult = `${res.status} OK\n${JSON.stringify(res.body, null, 2)}`;
    } catch (err: any) {
      protectedResult = `${err.status} — ${JSON.stringify(err.error, null, 2)}`;
    }
    try {
      const res = await this.api.post(`/v1/auth/sessions/${this.sessionId() ?? 'current'}/tokens`, {});
      refreshResult = `${res.status} OK (unexpected)\n${JSON.stringify(res.body, null, 2)}`;
    } catch (err: any) {
      refreshResult = `${err.status} — ${JSON.stringify(err.error, null, 2)}`;
    }
    this.logoutDemo.set({ protected: protectedResult, refresh: refreshResult });
    this.busy.set(false);
  }
}
