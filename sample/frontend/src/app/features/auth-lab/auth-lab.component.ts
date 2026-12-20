import { Component, inject, signal, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { RouterModule } from '@angular/router';
import { ApiService } from '../../core/api.service';
import { NotifyService } from '../../core/notify.service';
import { AuthStore } from '../../core/auth.store';

@Component({
  selector: 'app-auth-lab',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule],
  template: `
<div class="page-container">
  <h2>Authorization lab</h2>
  <p style="color:var(--text-muted);max-width:640px;font-size:.875rem">
    Interactively explore the permission engine. Pick a permission and optionally a resource,
    then simulate or call the business service to see the result.
  </p>

  <!-- Permission check -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>Permission probe</strong></div>
    <div class="card-body">
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:.75rem;margin-bottom:.75rem">
        <div class="form-group" style="margin:0">
          <label>Permission (resource:action)</label>
          <input type="text" [(ngModel)]="probe.permission" class="form-control" placeholder="agents:read" />
        </div>
        <div class="form-group" style="margin:0">
          <label>Resource type (optional)</label>
          <input type="text" [(ngModel)]="probe.resourceType" class="form-control" placeholder="agents" />
        </div>
        <div class="form-group" style="margin:0">
          <label>Resource ID (optional)</label>
          <input type="text" [(ngModel)]="probe.resourceId" class="form-control" placeholder="uuid" />
        </div>
      </div>
      <button class="btn btn-primary" (click)="checkWhoami()" [disabled]="busy()">Check via /api/whoami</button>
      @if (probeResult()) {
        <div [class]="'alert ' + (probeResult()!.allowed ? 'alert-success' : 'alert-error')" style="margin-top:.75rem">
          {{ probeResult()!.allowed ? '✓ ALLOWED' : '✗ DENIED' }}
          @if (!probeResult()!.allowed) {
            <div style="font-size:.8rem;margin-top:.5rem">
              <strong>Why denied?</strong> Check the server log for requestId: <code>{{ probeResult()!.requestId }}</code>.<br/>
              Likely causes: no relationship grant, role lacks this permission, explicit DENY effect, condition failed, or no authorization storage adapter.
            </div>
          }
        </div>
      }
    </div>
  </div>

  <!-- Scenario runner -->
  <div class="card">
    <div class="card-header"><strong>Sharing scenario</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">
        Walks through: userA creates a resource &rarr; userB is denied &rarr; userA shares with userB &rarr; userB is allowed &rarr; revoke &rarr; denied again.
        Uses the business service /api/agents endpoint.
      </p>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:.75rem;margin-bottom:1rem">
        <div class="form-group" style="margin:0">
          <label>User A token (creator) &mdash; sign in first</label>
          <input type="text" [(ngModel)]="scenario.userAToken" class="form-control" placeholder="Paste access token or use current session" />
        </div>
        <div class="form-group" style="margin:0">
          <label>User B token (will be granted access)</label>
          <input type="text" [(ngModel)]="scenario.userBToken" class="form-control" placeholder="Paste access token for a second user" />
        </div>
      </div>
      <button class="btn btn-primary" (click)="runScenario()" [disabled]="busy() || scenarioRunning()">Run scenario</button>
      @if (scenarioSteps().length) {
        <div style="margin-top:1rem">
          @for (step of scenarioSteps(); track step.i) {
            <div [class]="'scenario-step ' + step.status" style="border-left:3px solid;padding:.5rem .75rem;margin-bottom:.5rem;border-radius:0 6px 6px 0;"
              [style.border-color]="step.status === 'ok' ? '#22c55e' : step.status === 'error' ? '#ef4444' : 'var(--text-muted)'">
              <strong>Step {{ step.i }}: {{ step.label }}</strong>
              <pre style="font-size:.75rem;overflow:auto;max-height:100px;margin:.25rem 0 0">{{ step.result }}</pre>
            </div>
          }
        </div>
      }
    </div>
  </div>
</div>
  `,
})
export class AuthLabComponent {
  private api = inject(ApiService);
  private notify = inject(NotifyService);
  private store = inject(AuthStore);

  busy = signal(false);
  scenarioRunning = signal(false);
  probeResult = signal<{ allowed: boolean; requestId: string } | null>(null);
  scenarioSteps = signal<{ i: number; label: string; result: string; status: 'ok'|'error'|'pending' }[]>([]);

  probe = { permission: 'agents:read', resourceType: '', resourceId: '' };
  scenario = { userAToken: '', userBToken: '', resourceId: '' };

  async checkWhoami() {
    this.busy.set(true);
    this.probeResult.set(null);
    try {
      const res = await this.api.get<any>('/api/whoami');
      this.probeResult.set({ allowed: true, requestId: res.body?.requestId ?? '' });
    } catch (err: any) {
      if (err.status === 403) {
        this.probeResult.set({ allowed: false, requestId: err.error?.requestId ?? err.headers?.get?.('X-Request-Id') ?? 'see server log' });
      } else {
        this.notify.showApiError(err, 'Probe failed');
      }
    } finally {
      this.busy.set(false);
    }
  }

  async runScenario() {
    const ok = await this.notify.confirm(
      'This will create a test agent as user A, check user B is denied, grant access, verify user B is allowed, then revoke. Proceed?'
    );
    if (!ok) return;

    this.scenarioRunning.set(true);
    this.scenarioSteps.set([]);
    const steps: { i: number; label: string; result: string; status: 'ok'|'error'|'pending' }[] = [];
    const addStep = (i: number, label: string, result: string, status: 'ok'|'error') => {
      steps.push({ i, label, result, status });
      this.scenarioSteps.set([...steps]);
    };

    const progress = await this.notify.progress([
      'Step 1: User A creates a resource',
      'Step 2: User B is denied',
      'Step 3: User A grants user B access',
      'Step 4: User B is allowed',
      'Step 5: Revoke access',
      'Step 6: User B is denied again',
    ]);

    const tokenA = this.scenario.userAToken || this.store.accessToken();
    const tokenB = this.scenario.userBToken;

    // Step 1: A creates resource
    let resourceId = '';
    let userAId = '';
    let userBId = '';
    try {
      const res = await this.api.post<any>('/api/agents', { name: 'lab-test-agent-' + Date.now() },
        tokenA ? { headers: { Authorization: `Bearer ${tokenA}` } } : {});
      resourceId = res.body?.id ?? '';
      addStep(1, 'User A creates agent', JSON.stringify(res.body), 'ok');
    } catch (err: any) {
      addStep(1, 'User A creates agent', `${err.status}: ${JSON.stringify(err.error)}`, 'error');
      this.scenarioRunning.set(false); return;
    }

    // Step 2: B is denied
    try {
      const res = await this.api.get<any>(`/api/agents/${resourceId}`,
        tokenB ? { headers: { Authorization: `Bearer ${tokenB}` } } : {});
      addStep(2, 'User B reads agent (should be denied)', JSON.stringify(res.body), 'error');
    } catch (err: any) {
      addStep(2, `User B reads agent — ${err.status === 403 ? 'correctly denied 403' : err.status}`,
        JSON.stringify(err.error), err.status === 403 ? 'ok' : 'error');
    }

    // Step 3: A grants B
    try {
      // Get A's and B's user IDs from /api/whoami
      const whoamiA = await this.api.get<any>('/api/whoami',
        tokenA ? { headers: { Authorization: `Bearer ${tokenA}` } } : {});
      userAId = whoamiA.body?.userId ?? whoamiA.body?.id ?? '';
      const whoamiB = await this.api.get<any>('/api/whoami',
        tokenB ? { headers: { Authorization: `Bearer ${tokenB}` } } : {});
      userBId = whoamiB.body?.userId ?? whoamiB.body?.id ?? '';

      // Grant via admin relationships (requires admin token) or business service share endpoint
      const shareRes = await this.api.post<any>(`/api/agents/${resourceId}/share`, { userId: userBId },
        tokenA ? { headers: { Authorization: `Bearer ${tokenA}` } } : {});
      addStep(3, 'User A shares with user B', JSON.stringify(shareRes.body), 'ok');
    } catch (err: any) {
      addStep(3, `Share — ${err.status}`, JSON.stringify(err.error), 'error');
    }

    // Step 4: B can read
    try {
      const res = await this.api.get<any>(`/api/agents/${resourceId}`,
        tokenB ? { headers: { Authorization: `Bearer ${tokenB}` } } : {});
      addStep(4, 'User B reads agent (should be allowed)', JSON.stringify(res.body), 'ok');
    } catch (err: any) {
      addStep(4, `User B reads agent — ${err.status}`, JSON.stringify(err.error), 'error');
    }

    // Step 5: A revokes
    try {
      const revokeRes = await this.api.post<any>(`/api/agents/${resourceId}/unshare`, { userId: userBId },
        tokenA ? { headers: { Authorization: `Bearer ${tokenA}` } } : {});
      addStep(5, 'User A revokes access', JSON.stringify(revokeRes.body), 'ok');
    } catch (err: any) {
      addStep(5, `Revoke — ${err.status}`, JSON.stringify(err.error), 'error');
    }

    // Step 6: B is denied again
    try {
      const res = await this.api.get<any>(`/api/agents/${resourceId}`,
        tokenB ? { headers: { Authorization: `Bearer ${tokenB}` } } : {});
      addStep(6, 'User B reads agent (should be denied)', JSON.stringify(res.body), 'error');
    } catch (err: any) {
      addStep(6, `User B reads agent — ${err.status === 403 ? 'correctly denied 403' : err.status}`,
        JSON.stringify(err.error), err.status === 403 ? 'ok' : 'error');
    }

    this.scenarioRunning.set(false);
  }
}
