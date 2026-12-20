import { Component, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { environment } from '../../../environments/environment';
import { AuthStore } from '../../core/auth.store';
import { ThemeService } from '../../core/theme.service';
import { InspectorService } from '../../core/inspector.service';
import { NotifyService } from '../../core/notify.service';
import { decodeJwt } from '../../core/jwt.util';

@Component({
  selector: 'app-settings',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
<div class="page-container">
  <h2>Settings &amp; help</h2>

  <!-- Theme -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>Display</strong></div>
    <div class="card-body">
      <div style="display:flex;align-items:center;gap:1rem">
        <span>Theme:</span>
        <button class="btn btn-secondary" (click)="theme.toggle()">
          {{ theme.isDark() ? '☀️ Switch to light' : '🌙 Switch to dark' }}
        </button>
      </div>
    </div>
  </div>

  <!-- Session settings -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>Session behavior</strong></div>
    <div class="card-body">
      <div style="display:flex;flex-direction:column;gap:.75rem">
        <label style="display:flex;align-items:center;gap:.75rem;cursor:pointer">
          <input type="checkbox" [checked]="store.autoRefresh()" (change)="store.toggleAutoRefresh()" />
          Auto-refresh token on 401
        </label>
        <label style="display:flex;align-items:center;gap:.75rem;cursor:pointer">
          <input type="checkbox" [checked]="store.maskSecrets()" (change)="store.toggleMaskSecrets()" />
          Mask secrets in Request Inspector
        </label>
      </div>
    </div>
  </div>

  <!-- Inspector -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>Request Inspector</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">Keeps the last 200 requests in memory. Nothing is persisted to storage.</p>
      <button class="btn btn-secondary" (click)="clearInspector()">Clear inspector</button>
    </div>
  </div>

  <!-- JWT decoder -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>JWT decoder</strong></div>
    <div class="card-body">
      <div class="form-group">
        <label>Paste a JWT:</label>
        <textarea [(ngModel)]="jwtInput" rows="3" class="form-control" style="font-family:monospace;font-size:.8rem" placeholder="eyJ..."></textarea>
      </div>
      <button class="btn btn-secondary" (click)="decodeToken()">Decode</button>
      @if (decoded()) {
        <pre style="margin-top:.75rem;font-size:.75rem;overflow:auto;max-height:300px">{{ decoded() }}</pre>
      }
    </div>
  </div>

  <!-- API base -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>API configuration</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem">
        API base: <code>{{ apiBase || '(relative — same origin)' }}</code><br/>
        <span style="color:var(--text-muted);font-size:.8rem">
          All requests use relative URLs proxied through the dev server (port 4200) or nginx (Docker).
          This ensures Angular's CSRF handling and cookies work without CORS workarounds.
        </span>
      </p>
    </div>
  </div>

  <!-- Reset local state -->
  <div class="card" style="margin-bottom:1.5rem;border-color:#f97316">
    <div class="card-header" style="background:rgba(249,115,22,.08)"><strong>Reset local state</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">Clears in-memory session (token, user), theme preference, and inspector history.</p>
      <button class="btn btn-danger" (click)="resetState()">Reset local state</button>
    </div>
  </div>

  <!-- Keyboard shortcuts -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>Keyboard shortcuts</strong></div>
    <div class="card-body">
      <table class="data-table" style="width:100%">
        <thead><tr><th>Key</th><th>Action</th></tr></thead>
        <tbody>
          @for (s of shortcuts; track s.key) {
            <tr><td><kbd>{{ s.key }}</kbd></td><td>{{ s.action }}</td></tr>
          }
        </tbody>
      </table>
    </div>
  </div>

  <!-- About -->
  <div class="card">
    <div class="card-header"><strong>About &amp; guide map</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem">tsk-auth showcase frontend</p>
      <table class="data-table" style="width:100%">
        <thead><tr><th>Section</th><th>Path</th></tr></thead>
        <tbody>
          @for (g of guideMap; track g.title) {
            <tr><td>{{ g.title }}</td><td><code style="font-size:.75rem">{{ g.path }}</code></td></tr>
          }
        </tbody>
      </table>
    </div>
  </div>
</div>
  `,
})
export class SettingsComponent {
  store = inject(AuthStore);
  theme = inject(ThemeService);
  private inspector = inject(InspectorService);
  private notify = inject(NotifyService);

  jwtInput = '';
  decoded = signal('');
  apiBase = environment.apiBase;

  shortcuts = [
    { key: 'Ctrl+Shift+I', action: 'Toggle Request Inspector' },
    { key: 'Ctrl+Shift+T', action: 'Toggle dark/light theme' },
    { key: 'Ctrl+Shift+M', action: 'Toggle secret masking' },
  ];

  guideMap = [
    { title: 'Overview', path: 'docs/guide/01-overview.md' },
    { title: 'Sign-up & accounts', path: 'docs/guide/02-accounts.md' },
    { title: 'Configuration', path: 'docs/guide/03-configuration.md' },
    { title: 'Sessions & tokens', path: 'docs/guide/04-sessions.md' },
    { title: 'Second factors', path: 'docs/guide/06-factors.md' },
    { title: 'Social login', path: 'docs/guide/07-social-login.md' },
    { title: 'Authorization', path: 'docs/guide/08-authorization.md' },
    { title: 'Recovery & verification', path: 'docs/guide/05-recovery.md' },
  ];

  decodeToken() {
    const decoded = decodeJwt(this.jwtInput.trim());
    if (!decoded) { this.decoded.set('Invalid JWT'); return; }
    this.decoded.set(JSON.stringify(decoded, null, 2));
  }

  clearInspector() {
    this.inspector.clear();
    this.notify.toast('Inspector cleared', 'info');
  }

  async resetState() {
    const ok = await this.notify.confirm('Clear all local session state and theme preference?');
    if (!ok) return;
    this.store.clearSession();
    localStorage.removeItem('tsk-theme');
    this.inspector.clear();
    this.notify.toast('State reset', 'info');
  }
}
