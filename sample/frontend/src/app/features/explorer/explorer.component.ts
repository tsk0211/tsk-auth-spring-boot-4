import { Component, inject, signal, computed, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { Feature, FeatureArea } from '../../catalog/feature.types';
import { ALL_FEATURES } from '../../catalog/catalog.data';
import { CapabilityService } from '../../core/capability.service';
import { ApiService } from '../../core/api.service';
import { NotifyService } from '../../core/notify.service';
import { SchemaFormComponent } from '../../shared/schema-form/schema-form.component';

@Component({
  selector: 'app-explorer',
  standalone: true,
  imports: [CommonModule, FormsModule, SchemaFormComponent],
  template: `
    <div class="explorer-layout">
      <!-- Sidebar Filters & Catalog List -->
      <aside class="explorer-sidebar" aria-label="Feature Catalog">
        <div class="sidebar-header">
          <h2>Feature Catalog</h2>
          <span class="catalog-count">{{ filteredFeatures().length }} / {{ allFeatures.length }}</span>
        </div>

        <div class="search-box">
          <input 
            type="text" 
            placeholder="Search by path, title, method..." 
            [ngModel]="searchQuery()" 
            (ngModelChange)="searchQuery.set($event)"
            class="search-input"
          />
        </div>

        <div class="area-filter-pills" role="tablist" aria-label="Feature Areas">
          <button 
            type="button" 
            class="pill-btn" 
            [class.active]="selectedArea() === 'all'"
            (click)="selectedArea.set('all')"
          >All</button>
          @for (area of areas; track area) {
            <button 
              type="button" 
              class="pill-btn" 
              [class.active]="selectedArea() === area"
              (click)="selectedArea.set(area)"
            >{{ area }}</button>
          }
        </div>

        <div class="feature-nav-list">
          @for (feat of filteredFeatures(); track feat.id) {
            <div 
              class="feature-nav-item" 
              [class.selected]="selectedFeature()?.id === feat.id"
              [class.gated]="isGated(feat)"
              (click)="selectFeature(feat)"
            >
              <div class="nav-item-top">
                <span class="method-tag" [attr.data-method]="feat.method">{{ feat.method }}</span>
                <span class="feat-id">{{ feat.id }}</span>
                @if (isGated(feat)) {
                  <span class="gated-pill" title="Capability not enabled">Disabled</span>
                }
              </div>
              <div class="feat-nav-title">{{ feat.title }}</div>
              <div class="feat-nav-path">{{ feat.path }}</div>
            </div>
          }
        </div>
      </aside>

      <!-- Main Explorer Area -->
      <section class="explorer-main">
        @if (selectedFeature(); as feat) {
          <div class="feature-card">
            <!-- Header -->
            <div class="card-header">
              <div class="header-badges">
                <span class="method-tag-lg" [attr.data-method]="feat.method">{{ feat.method }}</span>
                <span class="area-badge">{{ feat.area }}</span>
                <span class="auth-badge">Auth: {{ feat.auth }}</span>
              </div>
              <h1 class="card-title">{{ feat.title }}</h1>
              <div class="endpoint-path-bar">
                <code>{{ getResolvedPath(feat) }}</code>
              </div>
            </div>

            <!-- Gating explanation banner if disabled -->
            @if (isGated(feat)) {
              <div class="gating-banner">
                <div class="gating-title">🔒 Feature Gated (Not Enabled)</div>
                <div class="gating-desc">{{ getGatingDetails(feat).hint }}</div>
                <div class="gating-prop">Backend Property: <code>{{ getGatingDetails(feat).property }}</code></div>
              </div>
            }

            <!-- Description & Docs -->
            <div class="description-section">
              <p class="desc-text">{{ feat.description }}</p>
              <div class="doc-links">
                <span>📖 Guide: <code>{{ feat.guide }}</code></span>
                @if (feat.source) {
                  <span>⚙️ Source: <code>{{ feat.source }}</code></span>
                }
              </div>
              @if (feat.gotchas && feat.gotchas.length > 0) {
                <div class="gotchas-box">
                  <strong>Important:</strong>
                  <ul>
                    @for (gotcha of feat.gotchas; track gotcha) {
                      <li>{{ gotcha }}</li>
                    }
                  </ul>
                </div>
              }
            </div>

            <!-- Form parameters -->
            <div class="form-sections">
              @if (feat.pathParams && feat.pathParams.length > 0) {
                <div class="param-group">
                  <h3>Path Parameters</h3>
                  <app-schema-form 
                    [fields]="feat.pathParams" 
                    [model]="pathParamsModel" 
                    [fillFrom]="feat.fillFrom"
                    (modelChange)="onFormChange()"
                  />
                </div>
              }

              @if (feat.query && feat.query.length > 0) {
                <div class="param-group">
                  <h3>Query Parameters</h3>
                  <app-schema-form 
                    [fields]="feat.query" 
                    [model]="queryModel" 
                    (modelChange)="onFormChange()"
                  />
                </div>
              }

              @if (feat.headers && feat.headers.length > 0) {
                <div class="param-group">
                  <h3>Headers</h3>
                  <app-schema-form 
                    [fields]="feat.headers" 
                    [model]="headersModel" 
                    (modelChange)="onFormChange()"
                  />
                </div>
              }

              @if (feat.body && feat.body.length > 0) {
                <div class="param-group">
                  <h3>Request Body</h3>
                  <app-schema-form 
                    [fields]="feat.body" 
                    [model]="bodyModel" 
                    [fillFrom]="feat.fillFrom"
                    (modelChange)="onFormChange()"
                  />
                </div>
              }
            </div>

            <!-- Request Preview -->
            <div class="preview-box">
              <div class="preview-header">
                <h3>Request Preview</h3>
                <button type="button" class="btn-copy" (click)="copyCurl(feat)">📋 Copy as cURL</button>
              </div>
              <pre><code>{{ getCurlPreview(feat) }}</code></pre>
            </div>

            <!-- Run Button -->
            <div class="action-bar">
              <button 
                type="button" 
                class="btn-run" 
                [disabled]="isGated(feat) || isRunning()"
                (click)="runEndpoint(feat)"
              >
                {{ isRunning() ? 'Executing...' : '▶ Run Endpoint' }}
              </button>
              @if (isGated(feat)) {
                <span class="disabled-hint">Cannot run: backend capability is not enabled</span>
              }
            </div>

            <!-- Live Response & Expectation Comparison -->
            @if (liveResponse()) {
              <div class="response-card" [class.resp-error]="liveResponse()?.isError">
                <div class="response-header">
                  <div class="resp-status">
                    <span class="status-code" [class.code-error]="liveResponse()?.isError" [class.code-ok]="!liveResponse()?.isError">
                      HTTP {{ liveResponse()?.status }}
                    </span>
                    <span class="resp-timing">{{ liveResponse()?.durationMs }}ms</span>
                  </div>

                  <!-- Expectation comparison -->
                  <div class="expectation-badge" [class.expect-ok]="isDocumentedOutcome(feat, liveResponse()?.status)" [class.expect-diff]="!isDocumentedOutcome(feat, liveResponse()?.status)">
                    {{ isDocumentedOutcome(feat, liveResponse()?.status) ? '✓ As documented' : '⚠️ Unexpected outcome' }}
                  </div>

                  <button type="button" class="btn-copy" (click)="copyResponseJson()">Copy JSON</button>
                </div>

                @if (liveResponse()?.requestId) {
                  <div class="request-id-row">
                    <span>Request ID: <code>{{ liveResponse()?.requestId }}</code></span>
                  </div>
                }

                <div class="response-content">
                  <pre><code>{{ liveResponse()?.data | json }}</code></pre>
                </div>

                <!-- Documented expectations reference -->
                <div class="documented-expectations">
                  <h4>Documented Outcomes:</h4>
                  <ul>
                    @for (exp of feat.expect; track exp.notes) {
                      <li>Status: <strong>{{ exp.status.join(', ') }}</strong> — {{ exp.notes }}</li>
                    }
                  </ul>
                </div>
              </div>
            }
          </div>
        } @else {
          <div class="empty-selection">
            <div class="empty-icon">🔍</div>
            <h2>Select an endpoint from the catalog</h2>
            <p>Every endpoint has a generated interactive form, request preview, and documentation comparison.</p>
          </div>
        }
      </section>
    </div>
  `,
  styles: [`
    .explorer-layout {
      display: flex;
      gap: 1.5rem;
      min-height: calc(100vh - 120px);
    }

    .explorer-sidebar {
      width: 380px;
      flex-shrink: 0;
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 1rem;
      display: flex;
      flex-direction: column;
      height: fit-content;
      max-height: 85vh;
    }

    .sidebar-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 0.75rem;
    }

    .sidebar-header h2 {
      margin: 0;
      font-size: 1.1rem;
    }

    .catalog-count {
      font-size: 0.75rem;
      background: var(--bg-subtle);
      padding: 0.15rem 0.5rem;
      border-radius: 999px;
      color: var(--text-muted);
    }

    .search-input {
      width: 100%;
      margin-bottom: 0.75rem;
    }

    .area-filter-pills {
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem;
      margin-bottom: 0.75rem;
    }

    .pill-btn {
      padding: 0.2rem 0.5rem;
      font-size: 0.7rem;
      background: var(--bg-subtle);
      border: 1px solid var(--border-subtle);
      border-radius: 999px;
      color: var(--text-secondary);
      cursor: pointer;
    }

    .pill-btn.active {
      background: var(--primary);
      color: #fff;
      border-color: var(--primary);
    }

    .feature-nav-list {
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 0.4rem;
      padding-right: 0.25rem;
    }

    .feature-nav-item {
      padding: 0.5rem 0.65rem;
      border: 1px solid var(--border-subtle);
      border-radius: 6px;
      cursor: pointer;
      background: var(--bg-primary);
      transition: all 0.15s;
    }

    .feature-nav-item:hover {
      background: var(--bg-active);
    }

    .feature-nav-item.selected {
      border-color: var(--primary);
      background: var(--primary-subtle);
    }

    .feature-nav-item.gated {
      opacity: 0.65;
    }

    .nav-item-top {
      display: flex;
      align-items: center;
      gap: 0.4rem;
      margin-bottom: 0.25rem;
    }

    .feat-id {
      font-size: 0.7rem;
      font-weight: 700;
      color: var(--text-muted);
    }

    .gated-pill {
      font-size: 0.65rem;
      background: var(--warning-subtle);
      color: var(--warning);
      padding: 0 0.3rem;
      border-radius: 3px;
      margin-left: auto;
      font-weight: 600;
    }

    .feat-nav-title {
      font-size: 0.8125rem;
      font-weight: 600;
      color: var(--text-primary);
    }

    .feat-nav-path {
      font-family: var(--font-mono);
      font-size: 0.7rem;
      color: var(--text-muted);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .method-tag, .method-tag-lg {
      font-size: 0.65rem;
      font-weight: 700;
      padding: 0.1rem 0.35rem;
      border-radius: 3px;
      color: #fff;
    }

    .method-tag-lg {
      font-size: 0.8rem;
      padding: 0.2rem 0.5rem;
    }

    .method-tag[data-method="GET"], .method-tag-lg[data-method="GET"] { background: #0284c7; }
    .method-tag[data-method="POST"], .method-tag-lg[data-method="POST"] { background: #16a34a; }
    .method-tag[data-method="PUT"], .method-tag-lg[data-method="PUT"] { background: #d97706; }
    .method-tag[data-method="PATCH"], .method-tag-lg[data-method="PATCH"] { background: #9333ea; }
    .method-tag[data-method="DELETE"], .method-tag-lg[data-method="DELETE"] { background: #dc2626; }

    .explorer-main {
      flex: 1;
    }

    .feature-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 1.5rem;
      box-shadow: var(--shadow-sm);
    }

    .card-header {
      margin-bottom: 1rem;
    }

    .header-badges {
      display: flex;
      gap: 0.5rem;
      align-items: center;
      margin-bottom: 0.5rem;
    }

    .area-badge, .auth-badge {
      font-size: 0.75rem;
      padding: 0.15rem 0.5rem;
      border-radius: 4px;
      background: var(--bg-subtle);
      color: var(--text-secondary);
      border: 1px solid var(--border-subtle);
    }

    .card-title {
      margin: 0 0 0.5rem 0;
      font-size: 1.5rem;
      letter-spacing: -0.02em;
    }

    .endpoint-path-bar {
      background: var(--code-bg);
      border: 1px solid var(--code-border);
      padding: 0.5rem 0.75rem;
      border-radius: 6px;
      font-family: var(--font-mono);
      font-size: 0.875rem;
    }

    .gating-banner {
      background: var(--warning-subtle);
      border: 1px solid var(--warning);
      border-radius: 6px;
      padding: 0.75rem 1rem;
      margin-bottom: 1rem;
      color: var(--text-primary);
    }

    .gating-title {
      font-weight: 700;
      margin-bottom: 0.25rem;
    }

    .gating-desc {
      font-size: 0.8125rem;
      margin-bottom: 0.25rem;
    }

    .gating-prop {
      font-size: 0.75rem;
    }

    .description-section {
      margin-bottom: 1.5rem;
    }

    .desc-text {
      color: var(--text-secondary);
      font-size: 0.9375rem;
      line-height: 1.5;
      margin-bottom: 0.5rem;
    }

    .doc-links {
      display: flex;
      gap: 1rem;
      font-size: 0.75rem;
      color: var(--text-muted);
      flex-wrap: wrap;
    }

    .gotchas-box {
      margin-top: 0.75rem;
      background: var(--bg-subtle);
      border-left: 3px solid var(--warning);
      padding: 0.5rem 0.75rem;
      border-radius: 0 4px 4px 0;
      font-size: 0.8125rem;
    }

    .gotchas-box ul {
      margin: 0.25rem 0 0 1.25rem;
      padding: 0;
    }

    .form-sections {
      display: flex;
      flex-direction: column;
      gap: 1.25rem;
      margin-bottom: 1.5rem;
    }

    .param-group h3 {
      margin: 0 0 0.5rem 0;
      font-size: 0.9375rem;
      color: var(--text-primary);
      border-bottom: 1px solid var(--border-subtle);
      padding-bottom: 0.25rem;
    }

    .preview-box {
      margin-bottom: 1.5rem;
    }

    .preview-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 0.35rem;
    }

    .preview-header h3 {
      margin: 0;
      font-size: 0.875rem;
      color: var(--text-secondary);
    }

    .preview-box pre {
      background: var(--code-bg);
      border: 1px solid var(--code-border);
      border-radius: 6px;
      padding: 0.75rem;
      font-size: 0.75rem;
      overflow-x: auto;
      margin: 0;
    }

    .action-bar {
      display: flex;
      align-items: center;
      gap: 1rem;
      margin-bottom: 1.5rem;
    }

    .btn-run {
      background: var(--primary);
      color: #fff;
      border: none;
      padding: 0.6rem 1.5rem;
      font-size: 0.9375rem;
      font-weight: 600;
      border-radius: 6px;
      cursor: pointer;
    }

    .btn-run:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }

    .disabled-hint {
      font-size: 0.8125rem;
      color: var(--warning);
    }

    .btn-copy {
      padding: 0.25rem 0.5rem;
      font-size: 0.75rem;
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 4px;
      cursor: pointer;
    }

    .response-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 6px;
      padding: 1rem;
    }

    .response-card.resp-error {
      border-color: var(--danger);
    }

    .response-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 0.5rem;
      flex-wrap: wrap;
      gap: 0.5rem;
    }

    .resp-status {
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }

    .status-code {
      font-weight: 700;
      font-size: 0.875rem;
      padding: 0.2rem 0.4rem;
      border-radius: 4px;
    }

    .code-ok { background: var(--success-subtle); color: var(--success); }
    .code-error { background: var(--danger-subtle); color: var(--danger); }

    .resp-timing {
      font-size: 0.75rem;
      color: var(--text-muted);
    }

    .expectation-badge {
      font-size: 0.75rem;
      font-weight: 600;
      padding: 0.2rem 0.5rem;
      border-radius: 999px;
    }

    .expect-ok {
      background: var(--success-subtle);
      color: var(--success);
    }

    .expect-diff {
      background: var(--warning-subtle);
      color: var(--warning);
    }

    .request-id-row {
      font-size: 0.75rem;
      color: var(--text-muted);
      margin-bottom: 0.5rem;
    }

    .response-content pre {
      background: var(--code-bg);
      border: 1px solid var(--code-border);
      border-radius: 6px;
      padding: 0.75rem;
      max-height: 350px;
      overflow: auto;
      font-size: 0.75rem;
      margin: 0 0 1rem 0;
    }

    .documented-expectations {
      border-top: 1px solid var(--border-subtle);
      padding-top: 0.5rem;
      font-size: 0.75rem;
      color: var(--text-secondary);
    }

    .documented-expectations h4 {
      margin: 0 0 0.25rem 0;
      font-size: 0.75rem;
    }

    .documented-expectations ul {
      margin: 0;
      padding-left: 1.25rem;
    }

    .empty-selection {
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 4rem 2rem;
      text-align: center;
      color: var(--text-muted);
      background: var(--bg-surface);
      border: 1px dashed var(--border-color);
      border-radius: 8px;
    }

    .empty-icon {
      font-size: 3rem;
      margin-bottom: 1rem;
    }
  `]
})
export class ExplorerComponent implements OnInit {
  private route = inject(ActivatedRoute);
  private capability = inject(CapabilityService);
  private api = inject(ApiService);
  private notify = inject(NotifyService);

  readonly allFeatures = ALL_FEATURES;
  readonly areas: FeatureArea[] = [
    'public',
    'auth',
    'account',
    'factors',
    'sessions',
    'recovery',
    'verification',
    'admin',
    'authz',
    'business'
  ];

  searchQuery = signal<string>('');
  selectedArea = signal<string>('all');
  selectedFeature = signal<Feature | null>(null);

  pathParamsModel: Record<string, any> = {};
  queryModel: Record<string, any> = {};
  headersModel: Record<string, any> = {};
  bodyModel: Record<string, any> = {};

  isRunning = signal<boolean>(false);
  liveResponse = signal<any | null>(null);

  readonly filteredFeatures = computed(() => {
    const q = this.searchQuery().toLowerCase().trim();
    const area = this.selectedArea();

    return this.allFeatures.filter(f => {
      if (area !== 'all' && f.area !== area) return false;
      if (q) {
        const matchesTitle = f.title.toLowerCase().includes(q);
        const matchesPath = f.path.toLowerCase().includes(q);
        const matchesMethod = f.method.toLowerCase().includes(q);
        const matchesId = f.id.toLowerCase().includes(q);
        const matchesDesc = f.description.toLowerCase().includes(q);
        if (!matchesTitle && !matchesPath && !matchesMethod && !matchesId && !matchesDesc) {
          return false;
        }
      }
      return true;
    });
  });

  ngOnInit(): void {
    // Select initial feature if provided in query params
    this.route.queryParams.subscribe(params => {
      if (params['feature']) {
        const found = this.allFeatures.find(f => f.id === params['feature']);
        if (found) {
          this.selectFeature(found);
          return;
        }
      }
      if (!this.selectedFeature() && this.allFeatures.length > 0) {
        this.selectFeature(this.allFeatures[0]);
      }
    });
  }

  selectFeature(feat: Feature): void {
    this.selectedFeature.set(feat);
    this.pathParamsModel = {};
    this.queryModel = {};
    this.headersModel = {};
    this.bodyModel = {};
    this.liveResponse.set(null);
  }

  onFormChange(): void {
    // Trigger preview re-evaluation
  }

  isGated(feat: Feature): boolean {
    if (!feat.needs || feat.needs.length === 0) return false;
    return feat.needs.some(need => !this.capability.isCapabilityEnabled(need));
  }

  getGatingDetails(feat: Feature): { hint: string; property: string } {
    if (!feat.needs || feat.needs.length === 0) {
      return { hint: '', property: '' };
    }
    const missing = feat.needs.find(need => !this.capability.isCapabilityEnabled(need));
    if (missing) {
      const info = this.capability.getGatingInfo(missing);
      return {
        hint: info.hint,
        property: info.property
      };
    }
    return { hint: '', property: '' };
  }

  getResolvedPath(feat: Feature): string {
    let resolved = feat.path;
    if (feat.pathParams) {
      for (const p of feat.pathParams) {
        const val = this.pathParamsModel[p.name];
        resolved = resolved.replace(`{${p.name}}`, val !== undefined && val !== '' ? String(val) : `{${p.name}}`);
      }
    }
    return resolved;
  }

  getCurlPreview(feat: Feature): string {
    const resolvedPath = this.getResolvedPath(feat);
    return this.api.generateCurl(feat.method, resolvedPath, this.headersModel, this.bodyModel);
  }

  copyCurl(feat: Feature): void {
    const curl = this.getCurlPreview(feat);
    navigator.clipboard.writeText(curl);
    this.notify.toast('info', 'cURL command copied to clipboard');
  }

  async runEndpoint(feat: Feature): Promise<void> {
    this.isRunning.set(true);
    const startTime = Date.now();
    const resolvedPath = this.getResolvedPath(feat);

    try {
      let res: any;
      const opts = { headers: this.headersModel, params: this.queryModel };

      switch (feat.method) {
        case 'GET':    res = await this.api.get(resolvedPath, opts); break;
        case 'POST':   res = await this.api.post(resolvedPath, this.bodyModel, opts); break;
        case 'PUT':    res = await this.api.put(resolvedPath, this.bodyModel, opts); break;
        case 'PATCH':  res = await this.api.patch(resolvedPath, this.bodyModel, opts); break;
        case 'DELETE': res = await this.api.delete(resolvedPath, { ...opts, body: this.bodyModel }); break;
      }

      const duration = Date.now() - startTime;
      this.liveResponse.set({
        status: res?.status ?? 200,
        durationMs: duration,
        data: res?.body,
        isError: false,
        requestId: res?.body?.requestId || 'N/A'
      });
      this.notify.toast('success', `Completed: ${feat.title}`);
    } catch (err: any) {
      const duration = Date.now() - startTime;
      this.liveResponse.set({
        status: err.status || 500,
        durationMs: duration,
        data: err.error || { message: err.message },
        isError: true,
        requestId: err.error?.requestId || err.headers?.get?.('X-Request-Id') || 'N/A'
      });
      this.notify.showApiError(err);
    } finally {
      this.isRunning.set(false);
    }
  }

  isDocumentedOutcome(feat: Feature, status: number): boolean {
    if (!feat.expect) return true;
    return feat.expect.some(e => e.status.includes(status));
  }

  copyResponseJson(): void {
    const jsonStr = JSON.stringify(this.liveResponse()?.data, null, 2);
    navigator.clipboard.writeText(jsonStr);
    this.notify.toast('info', 'Response JSON copied');
  }
}
