import { Component, inject, signal, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { RouterModule } from '@angular/router';
import { ApiService } from '../../core/api.service';
import { NotifyService } from '../../core/notify.service';
import { AuthStore } from '../../core/auth.store';
import { CapabilityService } from '../../core/capability.service';

@Component({
  selector: 'app-admin',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule],
  template: `
<div class="page-container">
  <h2>Admin console</h2>

  @if (!isAdmin()) {
    <div class="gated-banner">
      <strong>Admin access required</strong><br/>
      This page is visible only for accounts with the OWNER or ADMIN role.<br/>
      Sign in with the bootstrap owner account to access it.
    </div>
  } @else {

  <!-- D1: Metadata matrix -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header" style="display:flex;justify-content:space-between;align-items:center">
      <strong>D1 &mdash; Roles &amp; permissions matrix</strong>
      <button class="btn btn-secondary btn-sm" (click)="loadMetadata()" [disabled]="busy()">&#8635; Reload</button>
    </div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">GET /v1/auth/admin/metadata</p>
      @if (metadata()) {
        <div style="overflow:auto">
          <table class="data-table" style="width:100%;min-width:600px">
            <thead>
              <tr>
                <th>Role</th>
                @for (p of allPermissions(); track p) { <th style="font-size:.75rem">{{ p }}</th> }
              </tr>
            </thead>
            <tbody>
              @for (role of allRoles(); track role.name) {
                <tr>
                  <td><strong>{{ role.name }}</strong></td>
                  @for (p of allPermissions(); track p) {
                    <td style="text-align:center">
                      {{ role.permissions?.includes(p) ? '✓' : '' }}
                    </td>
                  }
                </tr>
              }
            </tbody>
          </table>
        </div>
      } @else {
        <p style="color:var(--text-muted)">Not loaded yet.</p>
      }
    </div>
  </div>

  <!-- D2: Create role -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>D2 &mdash; Create role</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">
        POST /v1/auth/admin/roles — name must match ^[A-Z][A-Z0-9_]&#123;1,49&#125;$, OWNER is reserved, you can only grant permissions you hold
      </p>
      <form (ngSubmit)="createRole()">
        <div class="form-group">
          <label>Role name</label>
          <input type="text" [(ngModel)]="newRole.name" name="roleName" class="form-control" placeholder="MY_ROLE" />
        </div>
        <div class="form-group">
          <label>Permissions (comma-separated)</label>
          <input type="text" [(ngModel)]="newRole.permissions" name="perms" class="form-control" placeholder="resource:action,other:action" />
        </div>
        <button type="submit" class="btn btn-primary" [disabled]="busy()">Create role</button>
      </form>
    </div>
  </div>

  <!-- D3: Users list -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header" style="display:flex;justify-content:space-between;align-items:center">
      <strong>D3 &mdash; Users</strong>
      <button class="btn btn-secondary btn-sm" (click)="loadUsers()" [disabled]="busy()">&#8635; Reload</button>
    </div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">GET /v1/auth/admin/users</p>
      <div style="display:flex;gap:.5rem;margin-bottom:.75rem">
        <input type="text" [(ngModel)]="userSearch" class="form-control" placeholder="Search email/username..." style="flex:1" />
        <button class="btn btn-secondary" (click)="loadUsers()" [disabled]="busy()">Search</button>
      </div>
      @if (users().length) {
        <table class="data-table" style="width:100%">
          <thead><tr><th>Email</th><th>Status</th><th>Created</th><th>Actions</th></tr></thead>
          <tbody>
            @for (u of users(); track u.id) {
              <tr>
                <td>{{ u.email }}</td>
                <td>{{ u.status }}</td>
                <td>{{ u.createdAt | date:'short' }}</td>
                <td style="display:flex;gap:.25rem;flex-wrap:wrap">
                  <button class="btn btn-secondary btn-sm" (click)="suspendUser(u)" [disabled]="busy()">Suspend</button>
                  <button class="btn btn-secondary btn-sm" (click)="activateUser(u)" [disabled]="busy()">Activate</button>
                  <button class="btn btn-danger btn-sm" (click)="deleteUser(u)" [disabled]="busy()">Delete</button>
                </td>
              </tr>
            }
          </tbody>
        </table>
      } @else {
        <p style="color:var(--text-muted)">No users loaded.</p>
      }
    </div>
  </div>

  <!-- D4: Relationships -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>D4 &mdash; Grant relationship</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">
        POST /v1/auth/admin/users/&#123;id&#125;/relationships — no self-grant, no granting beyond your access, no OWNER role
      </p>
      <form (ngSubmit)="grantRelationship()">
        <div class="form-group">
          <label>User ID</label>
          <input type="text" [(ngModel)]="relForm.userId" name="relUserId" class="form-control" />
        </div>
        <div class="form-group">
          <label>Role</label>
          <input type="text" [(ngModel)]="relForm.role" name="relRole" class="form-control" placeholder="ADMIN" />
        </div>
        <div class="form-group">
          <label>Resource type (optional)</label>
          <input type="text" [(ngModel)]="relForm.resourceType" name="relResType" class="form-control" placeholder="Leave blank for global" />
        </div>
        <div class="form-group">
          <label>Resource ID (optional)</label>
          <input type="text" [(ngModel)]="relForm.resourceId" name="relResId" class="form-control" />
        </div>
        <div class="form-group">
          <label>Effect</label>
          <select [(ngModel)]="relForm.effect" name="relEffect" class="form-control">
            <option value="ALLOW">ALLOW</option>
            <option value="DENY">DENY</option>
          </select>
        </div>
        <button type="submit" class="btn btn-primary" [disabled]="busy()">Grant</button>
      </form>
    </div>
  </div>

  <!-- D5: Signing keys -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header"><strong>D5 &mdash; Rotate signing key</strong></div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">POST /v1/auth/admin/signingkeys — rotates the key; existing tokens remain valid until expiry</p>
      <button class="btn btn-danger" (click)="rotateKey()" [disabled]="busy()">Rotate signing key</button>
      @if (jwks()) {
        <pre style="margin-top:.75rem;font-size:.75rem;overflow:auto;max-height:200px">{{ jwks() }}</pre>
      }
    </div>
  </div>

  <!-- D6: Resource types -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header" style="display:flex;justify-content:space-between">
      <strong>D6 &mdash; Resource types</strong>
      <button class="btn btn-secondary btn-sm" (click)="loadResources()" [disabled]="busy()">&#8635; Reload</button>
    </div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">GET /v1/auth/authorization/resources</p>
      @if (resourceTypes().length) {
        <ul style="margin:0;padding-left:1.25rem">
          @for (r of resourceTypes(); track r) { <li><code>{{ r }}</code></li> }
        </ul>
      } @else {
        <p style="color:var(--text-muted)">Not loaded.</p>
      }
    </div>
  </div>

  <!-- D7: Policies -->
  <div class="card" style="margin-bottom:1.5rem">
    <div class="card-header" style="display:flex;justify-content:space-between">
      <strong>D7 &mdash; Policies (ABAC)</strong>
      <button class="btn btn-secondary btn-sm" (click)="loadPolicies()" [disabled]="busy()">&#8635; Reload</button>
    </div>
    <div class="card-body">
      <p style="font-size:.875rem;color:var(--text-muted)">GET/POST /v1/auth/authorization/policies</p>
      <div style="margin-bottom:1rem">
        <p style="font-size:.875rem;font-weight:600;margin-bottom:.5rem">Create policy (raw JSON body):</p>
        <textarea [(ngModel)]="policyJson" rows="5" class="form-control" style="font-family:monospace;font-size:.8rem"
          [placeholder]="policyPlaceholder"></textarea>
        <button class="btn btn-primary" style="margin-top:.5rem" (click)="createPolicy()" [disabled]="busy()">Create policy</button>
        <p style="font-size:.8rem;color:var(--text-muted);margin-top:.25rem">
          Shape unknown — showing raw JSON. Read PolicyAdminApi for exact fields.
        </p>
      </div>
      @if (policies().length) {
        @for (p of policies(); track p.id) {
          <div style="border:1px solid var(--border-color);border-radius:6px;padding:.75rem;margin-bottom:.5rem">
            <div style="display:flex;justify-content:space-between;align-items:center">
              <strong>{{ p.name || p.id }}</strong>
              <span>{{ p.status }}</span>
            </div>
            <pre style="font-size:.75rem;overflow:auto;max-height:100px">{{ p | json }}</pre>
            <div style="display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.5rem">
              <button class="btn btn-secondary btn-sm" (click)="simulatePolicy(p.id)">Simulate</button>
              <button class="btn btn-secondary btn-sm" (click)="validatePolicy(p.id)">Validate</button>
            </div>
          </div>
        }
      } @else {
        <p style="color:var(--text-muted)">No policies loaded.</p>
      }
    </div>
  </div>

  }
</div>
  `,
})
export class AdminComponent implements OnInit {
  private api = inject(ApiService);
  private notify = inject(NotifyService);
  private store = inject(AuthStore);

  busy = signal(false);
  metadata = signal<any>(null);
  users = signal<any[]>([]);
  resourceTypes = signal<string[]>([]);
  policies = signal<any[]>([]);
  jwks = signal('');
  allRoles = signal<any[]>([]);
  allPermissions = signal<string[]>([]);

  newRole = { name: '', permissions: '' };
  userSearch = '';
  relForm = { userId: '', role: '', resourceType: '', resourceId: '', effect: 'ALLOW' };
  policyJson = '';
  policyPlaceholder = '{"name":"my-policy","effect":"ALLOW","conditions":[]}';

  isAdmin = () => {
    const u = this.store.user();
    return u && (u.role === 'OWNER' || u.role === 'ADMIN' || u.roles?.some(r => r === 'OWNER' || r === 'ADMIN'));
  };

  async ngOnInit() {
    if (this.isAdmin()) {
      await Promise.allSettled([this.loadMetadata(), this.loadUsers(), this.loadResources()]);
    }
  }

  async loadMetadata() {
    this.busy.set(true);
    try {
      const res = await this.api.get<any>('/v1/auth/admin/metadata');
      this.metadata.set(res.body);
      const roles = res.body?.roles ?? [];
      this.allRoles.set(roles);
      const perms = new Set<string>();
      for (const role of roles) { for (const p of role.permissions ?? []) perms.add(p); }
      this.allPermissions.set([...perms]);
    } catch (err: any) {
      this.notify.showApiError(err, 'Could not load metadata');
    } finally {
      this.busy.set(false);
    }
  }

  async createRole() {
    if (!this.newRole.name) return;
    this.busy.set(true);
    const perms = this.newRole.permissions.split(',').map(p => p.trim()).filter(Boolean);
    try {
      await this.api.post('/v1/auth/admin/roles', { name: this.newRole.name, permissions: perms });
      this.notify.toast('Role created!', 'success');
      await this.loadMetadata();
      this.newRole = { name: '', permissions: '' };
    } catch (err: any) {
      this.notify.showApiError(err, 'Create role failed');
    } finally {
      this.busy.set(false);
    }
  }

  async loadUsers() {
    this.busy.set(true);
    try {
      const params: any = {};
      if (this.userSearch) params.search = this.userSearch;
      const res = await this.api.get<any>('/v1/auth/admin/users', { params });
      this.users.set(res.body?.content ?? res.body ?? []);
    } catch (err: any) {
      this.notify.showApiError(err, 'Could not load users');
    } finally {
      this.busy.set(false);
    }
  }

  async suspendUser(user: any) {
    this.busy.set(true);
    try {
      await this.api.put(`/v1/auth/admin/users/${user.id}/status`, { status: 'SUSPENDED' });
      this.notify.toast('User suspended', 'success');
      await this.loadUsers();
    } catch (err: any) {
      this.notify.showApiError(err, 'Suspend failed');
    } finally {
      this.busy.set(false);
    }
  }

  async activateUser(user: any) {
    this.busy.set(true);
    try {
      await this.api.put(`/v1/auth/admin/users/${user.id}/status`, { status: 'ACTIVE' });
      this.notify.toast('User activated', 'success');
      await this.loadUsers();
    } catch (err: any) {
      this.notify.showApiError(err, 'Activate failed');
    } finally {
      this.busy.set(false);
    }
  }

  async deleteUser(user: any) {
    const ok = await this.notify.confirm(`Delete user ${user.email}? This is a soft delete.`);
    if (!ok) return;
    this.busy.set(true);
    try {
      await this.api.delete(`/v1/auth/admin/users/${user.id}`);
      this.notify.toast('User deleted', 'success');
      await this.loadUsers();
    } catch (err: any) {
      this.notify.showApiError(err, 'Delete failed');
    } finally {
      this.busy.set(false);
    }
  }

  async grantRelationship() {
    if (!this.relForm.userId || !this.relForm.role) return;
    this.busy.set(true);
    const body: any = { role: this.relForm.role, effect: this.relForm.effect };
    if (this.relForm.resourceType) body.resourceType = this.relForm.resourceType;
    if (this.relForm.resourceId) body.resourceId = this.relForm.resourceId;
    try {
      await this.api.post(`/v1/auth/admin/users/${this.relForm.userId}/relationships`, body);
      this.notify.toast('Relationship granted!', 'success');
    } catch (err: any) {
      this.notify.showApiError(err, 'Grant failed');
    } finally {
      this.busy.set(false);
    }
  }

  async rotateKey() {
    const ok = await this.notify.confirm('Rotate the signing key? All new tokens will use the new key. Existing tokens remain valid until expiry.');
    if (!ok) return;
    this.busy.set(true);
    try {
      await this.api.post('/v1/auth/admin/signingkeys', {});
      const jwksRes = await this.api.get('/.well-known/jwks.json');
      this.jwks.set(JSON.stringify(jwksRes.body, null, 2));
      this.notify.toast('Key rotated! New JWKS loaded.', 'success');
    } catch (err: any) {
      this.notify.showApiError(err, 'Key rotation failed');
    } finally {
      this.busy.set(false);
    }
  }

  async loadResources() {
    this.busy.set(true);
    try {
      const res = await this.api.get<any>('/v1/auth/authorization/resources');
      this.resourceTypes.set(res.body ?? []);
    } catch { /* gated */ } finally {
      this.busy.set(false);
    }
  }

  async loadPolicies() {
    this.busy.set(true);
    try {
      const res = await this.api.get<any[]>('/v1/auth/authorization/policies');
      this.policies.set(res.body ?? []);
    } catch (err: any) {
      this.notify.showApiError(err, 'Could not load policies');
    } finally {
      this.busy.set(false);
    }
  }

  async createPolicy() {
    let body: any;
    try { body = JSON.parse(this.policyJson); } catch { this.notify.toast('Invalid JSON', 'error'); return; }
    this.busy.set(true);
    try {
      await this.api.post('/v1/auth/authorization/policies', body);
      this.notify.toast('Policy created!', 'success');
      await this.loadPolicies();
    } catch (err: any) {
      this.notify.showApiError(err, 'Create policy failed');
    } finally {
      this.busy.set(false);
    }
  }

  async simulatePolicy(policyId: string) {
    const subjectJson = await this.notify.prompt('Simulation subject JSON (user context):');
    if (!subjectJson) return;
    let body: any;
    try { body = JSON.parse(subjectJson); } catch { this.notify.toast('Invalid JSON', 'error'); return; }
    this.busy.set(true);
    try {
      const res = await this.api.post(`/v1/auth/authorization/policies/${policyId}/simulations`, body);
      this.notify.info(`Simulation result:\n${JSON.stringify(res.body, null, 2)}`);
    } catch (err: any) {
      this.notify.showApiError(err, 'Simulation failed');
    } finally {
      this.busy.set(false);
    }
  }

  async validatePolicy(policyId: string) {
    this.busy.set(true);
    try {
      const res = await this.api.post(`/v1/auth/authorization/policies/${policyId}/validations`, {});
      this.notify.info(`Validation result:\n${JSON.stringify(res.body, null, 2)}`);
    } catch (err: any) {
      this.notify.showApiError(err, 'Validation failed');
    } finally {
      this.busy.set(false);
    }
  }
}
