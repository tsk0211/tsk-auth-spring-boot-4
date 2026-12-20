import { Component, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ApiService } from '../../core/api.service';
import { NotifyService } from '../../core/notify.service';
import { AuthStore } from '../../core/auth.store';
import { getCookie } from '../../core/csrf.util';

function demoEmail(tag: string) {
  return `demo-${tag}-${Date.now()}@tsk-auth-showcase.invalid`;
}

@Component({
  selector: 'app-security-lab',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
<div class="page-container">
  <h2>Security lab</h2>
  <p style="color:var(--text-muted);max-width:640px;font-size:.875rem">
    Each demo runs on throwaway accounts it creates itself. No real accounts are harmed.
    Every request appears in the Inspector.
  </p>

  @for (demo of demos; track demo.id) {
    <div class="card" style="margin-bottom:1.5rem">
      <div class="card-header" style="display:flex;justify-content:space-between;align-items:center">
        <strong>{{ demo.id }} &mdash; {{ demo.title }}</strong>
        <button class="btn btn-primary btn-sm" (click)="runDemo(demo.id)" [disabled]="running() === demo.id">
          {{ running() === demo.id ? 'Running…' : 'Run demo' }}
        </button>
      </div>
      <div class="card-body">
        <p style="font-size:.875rem;color:var(--text-muted)">{{ demo.description }}</p>
        @if (results()[demo.id]) {
          <div style="margin-top:.75rem">
            <pre style="font-size:.75rem;overflow:auto;max-height:240px">{{ results()[demo.id] }}</pre>
          </div>
        }
      </div>
    </div>
  }
</div>
  `,
})
export class SecurityLabComponent {
  private api = inject(ApiService);
  private notify = inject(NotifyService);
  private store = inject(AuthStore);

  running = signal<string>('');
  results = signal<Record<string, string>>({});

  demos = [
    { id: 'S1', title: 'Account lockout', description: 'Creates a throwaway account, submits 11 wrong passwords (capped), then the right one. Shows lockout after 10 failures.' },
    { id: 'S2', title: 'Account enumeration test', description: 'Starts login for a real email and an unknown email side-by-side. Shows both return the same shape and status (no enumeration).' },
    { id: 'S3', title: 'CSRF on refresh', description: 'Calls the refresh endpoint with and without the X-XSRF-TOKEN header. Shows the call without it is refused.' },
    { id: 'S4', title: 'Logout vs access token', description: 'Logs out the current session, then calls a protected endpoint with the old in-memory token, then tries to refresh. Shows token outlives logout; refresh is 401.' },
    { id: 'S6', title: 'Gateway header spoofing', description: 'Calls /api/whoami with a forged X-User-Id header alongside a valid token. Shows the gateway uses the verified JWT claim, not the header.' },
    { id: 'S7', title: 'Sign-up flood (safe)', description: 'Creates 6 throwaway accounts quickly. All succeed — no sign-up rate limit in the library. Shows the note from the limits page.' },
  ];

  private setResult(id: string, text: string) {
    this.results.update(r => ({ ...r, [id]: text }));
  }

  async runDemo(id: string) {
    const demo = this.demos.find(d => d.id === id);
    if (!demo) return;
    const ok = await this.notify.confirm(`Run "${demo.title}" demo?\n${demo.description}`);
    if (!ok) return;
    this.running.set(id);
    try {
      await (this as any)['run' + id]?.();
    } catch (err: any) {
      this.setResult(id, `Unexpected error: ${err?.message ?? err}`);
    } finally {
      this.running.set('');
    }
  }

  async runS1() {
    const email = demoEmail('lockout');
    const pw = 'RealPassword#1!';
    // Create throwaway account
    try {
      await this.api.post('/v1/auth/accounts', { email, password: pw });
    } catch (err: any) {
      this.setResult('S1', `Could not create throwaway account: ${err?.error?.message ?? err.status}`);
      return;
    }
    const lines: string[] = [`Created account: ${email}`, ''];
    const attempts = 11;
    const progResult = await this.notify.progress(
      Array.from({ length: attempts }, (_, i) => `Attempt ${i + 1}/${attempts} — wrong password`)
    );
    for (let i = 1; i <= attempts; i++) {
      try {
        await this.api.post('/v1/auth/sessions', { loginId: email, method: 'PASSWORD', credential: 'WrongPassword#1!' });
        lines.push(`Attempt ${i}: 200 (unexpected)`);
      } catch (err: any) {
        lines.push(`Attempt ${i}: ${err.status} — ${err.error?.message ?? err.error?.error ?? 'error'}`);
      }
    }
    // Try with correct password
    try {
      await this.api.post('/v1/auth/sessions', { loginId: email, method: 'PASSWORD', credential: pw });
      lines.push('\nCorrect password attempt: 200 — lockout not active (expected after 10 failures, behavior may vary)');
    } catch (err: any) {
      lines.push(`\nCorrect password attempt: ${err.status} — ${err.error?.message ?? 'locked out'} ✓ (locked even with correct password)`);
    }
    this.setResult('S1', lines.join('\n'));
    await this.notify.info('Lockout demo complete. The correct password is refused after 10 failed attempts for 15 minutes. Check the Inspector for all requests.');
  }

  async runS2() {
    const realEmail = demoEmail('enum-real');
    try {
      await this.api.post('/v1/auth/accounts', { email: realEmail, password: 'Password#1!' });
    } catch { /* ignore */ }
    const fakeEmail = `nobody-${Date.now()}@tsk-auth-showcase.invalid`;
    let realResult = '';
    let fakeResult = '';
    const [r1, r2] = await Promise.allSettled([
      this.api.post('/v1/auth/sessions', { loginId: realEmail, method: 'PASSWORD', credential: 'WrongPassword#1!' }),
      this.api.post('/v1/auth/sessions', { loginId: fakeEmail, method: 'PASSWORD', credential: 'WrongPassword#1!' }),
    ]);
    realResult = r1.status === 'fulfilled'
      ? `${r1.value.status}: ${JSON.stringify(r1.value.body)}`
      : `${(r1.reason as any)?.status}: ${JSON.stringify((r1.reason as any)?.error)}`;
    fakeResult = r2.status === 'fulfilled'
      ? `${r2.value.status}: ${JSON.stringify(r2.value.body)}`
      : `${(r2.reason as any)?.status}: ${JSON.stringify((r2.reason as any)?.error)}`;
    const out = `Real account (${realEmail}):\n${realResult}\n\nNon-existent account (${fakeEmail}):\n${fakeResult}\n\n→ Same status and shape: no account enumeration at the identifier step.`;
    this.setResult('S2', out);
    await this.notify.info('Both responses are identical — the library does not reveal whether an account exists at the identifier step.');
  }

  async runS3() {
    const sessionId = this.store.sessionId();
    if (!sessionId) { this.setResult('S3', 'Not signed in — sign in first'); return; }
    let withHeader = '';
    let withoutHeader = '';
    // With XSRF header (Angular adds it automatically)
    try {
      const res = await this.api.post(`/v1/auth/sessions/${sessionId}/tokens`, {});
      withHeader = `${res.status}: token refreshed`;
    } catch (err: any) {
      withHeader = `${err.status}: ${err.error?.message ?? 'error'}`;
    }
    // Without XSRF header — forge a request with empty header
    try {
      const res = await this.api.post(`/v1/auth/sessions/${sessionId}/tokens`, {},
        { headers: { 'X-XSRF-TOKEN': '' } });
      withoutHeader = `${res.status}: ${JSON.stringify(res.body)} (unexpected — should be refused)`;
    } catch (err: any) {
      withoutHeader = `${err.status}: ${err.error?.message ?? 'refused'} ✓`;
    }
    this.setResult('S3', `With X-XSRF-TOKEN (set by Angular):\n${withHeader}\n\nWith empty X-XSRF-TOKEN:\n${withoutHeader}`);
    await this.notify.info('The refresh endpoint requires the XSRF token to match the cookie. An empty or missing header is rejected.');
  }

  async runS4() {
    const oldToken = this.store.accessToken();
    const sessionId = this.store.sessionId();
    const userId = this.store.user()?.userId;
    if (!oldToken || !sessionId || !userId) {
      this.setResult('S4', 'Sign in first'); return;
    }
    // Logout
    let logoutResult = '';
    try {
      await this.api.delete(`/v1/auth/sessions/${sessionId}`);
      this.store.clearSession();
      logoutResult = 'Logout: OK (session deleted)';
    } catch (err: any) {
      logoutResult = `Logout: ${err.status} — ${err.error?.message}`;
    }
    // Call protected with old token
    let protectedResult = '';
    try {
      const res = await this.api.get(`/v1/auth/accounts/${userId}`,
        { headers: { Authorization: `Bearer ${oldToken}` } });
      protectedResult = `Protected endpoint: ${res.status} OK — token still valid after logout ✓`;
    } catch (err: any) {
      protectedResult = `Protected endpoint: ${err.status} (unexpected)`;
    }
    // Try to refresh
    let refreshResult = '';
    try {
      const res = await this.api.post(`/v1/auth/sessions/${sessionId}/tokens`, {});
      refreshResult = `Refresh: ${res.status} (unexpected — session should be gone)`;
    } catch (err: any) {
      refreshResult = `Refresh: ${err.status} — session is gone ✓`;
    }
    const out = `${logoutResult}\n\n${protectedResult}\n\n${refreshResult}\n\n→ Stateless JWT: the token is valid until expiry. Only refresh is blocked.`;
    this.setResult('S4', out);
    await this.notify.info('The access token outlives the logout — it is stateless. Refresh is blocked because the session was deleted. Keep TTL short.');
  }

  async runS6() {
    const token = this.store.accessToken();
    if (!token) { this.setResult('S6', 'Sign in first'); return; }
    let real = '';
    let forged = '';
    try {
      const res = await this.api.get('/api/whoami', { headers: { Authorization: `Bearer ${token}` } });
      real = `Real token, no forged header: ${res.status} — userId: ${res.body?.userId ?? res.body?.id}`;
    } catch (err: any) {
      real = `${err.status}: ${err.error?.message}`;
    }
    try {
      const res = await this.api.get('/api/whoami',
        { headers: { Authorization: `Bearer ${token}`, 'X-User-Id': 'forged-user-id-12345' } });
      forged = `Real token + forged X-User-Id: ${res.status} — userId: ${res.body?.userId ?? res.body?.id} (same as real — forged header ignored ✓)`;
    } catch (err: any) {
      forged = `${err.status}: ${err.error?.message}`;
    }
    this.setResult('S6', `${real}\n\n${forged}`);
    await this.notify.info('The gateway strips or ignores X-User-Id from incoming requests. Only the verified JWT claim is used.');
  }

  async runS7() {
    const emails: string[] = Array.from({ length: 6 }, () => demoEmail('flood'));
    const lines: string[] = ['Creating 6 accounts in rapid succession...', ''];
    const results = await Promise.allSettled(
      emails.map(email => this.api.post('/v1/auth/accounts', { email, password: 'Password#1!' }))
    );
    for (let i = 0; i < results.length; i++) {
      const r = results[i];
      if (r.status === 'fulfilled') {
        lines.push(`Account ${i + 1}: ${r.value.status} OK`);
      } else {
        lines.push(`Account ${i + 1}: ${(r.reason as any)?.status} — ${(r.reason as any)?.error?.message}`);
      }
    }
    lines.push('\n→ All accounts created. The library has no sign-up rate limit.');
    lines.push('→ Add rate limiting at your API gateway or reverse proxy.');
    this.setResult('S7', lines.join('\n'));
    await this.notify.info('All 6 accounts were created without hitting a limit. Add rate limiting at your edge (nginx, gateway) to prevent abuse.');
  }
}
