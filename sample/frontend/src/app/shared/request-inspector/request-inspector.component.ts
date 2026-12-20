import { Component, inject, signal, computed } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { InspectorService, InspectorEntry } from '../../core/inspector.service';
import { ApiService } from '../../core/api.service';
import { NotifyService } from '../../core/notify.service';

@Component({
  selector: 'app-request-inspector',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    @if (inspector.isOpen()) {
      <aside class="inspector-drawer" aria-label="Request Inspector">
        <div class="inspector-header">
          <div class="header-left">
            <span class="inspector-title">📡 Request Inspector</span>
            <span class="entry-badge">{{ filteredEntries().length }} / {{ inspector.entries().length }}</span>
            @if (inspector.errorCount() > 0) {
              <span class="error-badge">{{ inspector.errorCount() }} errors</span>
            }
          </div>

          <div class="header-controls">
            <input 
              type="text" 
              class="filter-input" 
              placeholder="Filter by URL or method..." 
              [ngModel]="filterText()" 
              (ngModelChange)="filterText.set($event)"
            />
            <label class="control-label">
              <input 
                type="checkbox" 
                [ngModel]="errorsOnly()" 
                (ngModelChange)="errorsOnly.set($event)"
              />
              Errors only
            </label>
            <label class="control-label">
              <input 
                type="checkbox" 
                [ngModel]="inspector.globalMaskSecrets()" 
                (ngModelChange)="inspector.toggleGlobalMask()"
              />
              Mask Secrets
            </label>
            <button type="button" class="btn-sm btn-subtle" (click)="inspector.clear()">Clear</button>
            <button type="button" class="btn-sm btn-subtle" (click)="inspector.toggleOpen()">✕ Close</button>
          </div>
        </div>

        <div class="inspector-body">
          <!-- Request list -->
          <div class="entries-list">
            @if (filteredEntries().length === 0) {
              <div class="empty-list">No requests recorded.</div>
            } @else {
              @for (entry of filteredEntries(); track entry.id) {
                <div 
                  class="entry-row" 
                  [class.selected]="selectedEntry()?.id === entry.id"
                  [class.error-row]="entry.isError"
                  (click)="selectedEntry.set(entry)"
                >
                  <span class="method-tag" [attr.data-method]="entry.method">{{ entry.method }}</span>
                  <span class="status-tag" [class.status-error]="entry.isError" [class.status-ok]="!entry.isError">
                    {{ entry.status }}
                  </span>
                  <span class="url-text" [title]="entry.url">{{ entry.url }}</span>
                  <span class="duration-text">{{ entry.durationMs }}ms</span>
                  @if (entry.hasCsrfHeader) {
                    <span class="flag-tag" title="Includes X-XSRF-TOKEN">CSRF</span>
                  }
                </div>
              }
            }
          </div>

          <!-- Request details -->
          <div class="entry-detail">
            @if (selectedEntry(); as selected) {
              <div class="detail-header">
                <div class="detail-title">
                  <span class="method-tag" [attr.data-method]="selected.method">{{ selected.method }}</span>
                  <span class="detail-url">{{ selected.url }}</span>
                  <span class="status-tag" [class.status-error]="selected.isError" [class.status-ok]="!selected.isError">
                    {{ selected.status }}
                  </span>
                </div>
                <div class="detail-actions">
                  <button type="button" class="btn-sm" (click)="toggleReveal(selected)">
                    {{ selected.revealed ? '🔒 Mask' : '👁 Reveal' }}
                  </button>
                  <button type="button" class="btn-sm" (click)="copyCurl(selected)">Copy as cURL</button>
                  <button type="button" class="btn-sm" (click)="copyResponse(selected)">Copy JSON</button>
                </div>
              </div>

              <div class="detail-meta">
                <span><strong>Time:</strong> {{ selected.timestamp | date:'HH:mm:ss.SSS' }}</span>
                <span><strong>Duration:</strong> {{ selected.durationMs }}ms</span>
                <span><strong>CSRF Token:</strong> {{ selected.hasCsrfHeader ? 'Sent' : 'None' }}</span>
                <span><strong>Session Cookie:</strong> {{ selected.hasRefreshCookie ? 'Present' : 'None' }}</span>
              </div>

              <!-- Request Headers & Body -->
              <div class="detail-section">
                <h4>Request Headers</h4>
                <pre><code>{{ getDisplayHeaders(selected) | json }}</code></pre>
              </div>

              @if (selected.requestBody) {
                <div class="detail-section">
                  <h4>Request Body</h4>
                  <pre><code>{{ getDisplayRequestBody(selected) | json }}</code></pre>
                </div>
              }

              <!-- Response -->
              <div class="detail-section">
                <h4>Response Body</h4>
                <pre><code [class.text-error]="selected.isError">{{ getDisplayResponseBody(selected) | json }}</code></pre>
              </div>
            } @else {
              <div class="empty-detail">Select a request on the left to inspect headers, payload and response.</div>
            }
          </div>
        </div>
      </aside>
    }
  `,
  styles: [`
    .inspector-drawer {
      position: fixed;
      bottom: 0;
      left: 0;
      right: 0;
      height: 380px;
      background: var(--bg-surface);
      border-top: 2px solid var(--border-color);
      box-shadow: 0 -4px 12px rgba(0, 0, 0, 0.15);
      display: flex;
      flex-direction: column;
      z-index: 1000;
      font-size: 0.8125rem;
    }

    .inspector-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0.5rem 1rem;
      background: var(--bg-subtle);
      border-bottom: 1px solid var(--border-color);
      flex-wrap: wrap;
      gap: 0.5rem;
    }

    .header-left {
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }

    .inspector-title {
      font-weight: 600;
      color: var(--text-primary);
    }

    .entry-badge, .error-badge {
      font-size: 0.75rem;
      padding: 0.15rem 0.5rem;
      border-radius: 999px;
      font-weight: 600;
    }

    .entry-badge {
      background: var(--bg-active);
      color: var(--text-primary);
    }

    .error-badge {
      background: var(--danger-subtle);
      color: var(--danger);
    }

    .header-controls {
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }

    .filter-input {
      width: 180px;
      padding: 0.25rem 0.5rem;
      font-size: 0.75rem;
    }

    .control-label {
      display: flex;
      align-items: center;
      gap: 0.25rem;
      cursor: pointer;
      color: var(--text-secondary);
      font-size: 0.75rem;
    }

    .btn-sm {
      padding: 0.25rem 0.5rem;
      font-size: 0.75rem;
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      color: var(--text-primary);
      border-radius: 4px;
    }

    .btn-subtle {
      background: transparent;
      border: none;
    }

    .inspector-body {
      display: flex;
      flex: 1;
      overflow: hidden;
    }

    .entries-list {
      width: 350px;
      border-right: 1px solid var(--border-color);
      overflow-y: auto;
      background: var(--bg-primary);
    }

    .entry-row {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.4rem 0.75rem;
      border-bottom: 1px solid var(--border-subtle);
      cursor: pointer;
      transition: background 0.1s;
    }

    .entry-row:hover {
      background: var(--bg-active);
    }

    .entry-row.selected {
      background: var(--primary-subtle);
      border-left: 3px solid var(--primary);
    }

    .method-tag {
      font-size: 0.7rem;
      font-weight: 700;
      padding: 0.1rem 0.35rem;
      border-radius: 3px;
      text-transform: uppercase;
      background: #475569;
      color: #fff;
    }

    .method-tag[data-method="GET"] { background: #0284c7; }
    .method-tag[data-method="POST"] { background: #16a34a; }
    .method-tag[data-method="PUT"] { background: #d97706; }
    .method-tag[data-method="PATCH"] { background: #9333ea; }
    .method-tag[data-method="DELETE"] { background: #dc2626; }

    .status-tag {
      font-size: 0.75rem;
      font-weight: 600;
      padding: 0.1rem 0.3rem;
      border-radius: 3px;
    }

    .status-ok { color: var(--success); }
    .status-error { color: var(--danger); font-weight: 700; }

    .url-text {
      flex: 1;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      font-family: var(--font-mono);
      font-size: 0.75rem;
    }

    .duration-text {
      font-size: 0.7rem;
      color: var(--text-muted);
    }

    .flag-tag {
      font-size: 0.65rem;
      background: var(--bg-subtle);
      border: 1px solid var(--border-color);
      border-radius: 2px;
      padding: 0 0.2rem;
      color: var(--text-secondary);
    }

    .entry-detail {
      flex: 1;
      overflow-y: auto;
      padding: 1rem;
      background: var(--bg-surface);
    }

    .detail-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 0.5rem;
      padding-bottom: 0.5rem;
      border-bottom: 1px solid var(--border-subtle);
    }

    .detail-title {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      font-family: var(--font-mono);
      font-size: 0.875rem;
    }

    .detail-actions {
      display: flex;
      gap: 0.4rem;
    }

    .detail-meta {
      display: flex;
      gap: 1.5rem;
      margin-bottom: 1rem;
      color: var(--text-secondary);
      font-size: 0.75rem;
    }

    .detail-section {
      margin-bottom: 1rem;
    }

    .detail-section h4 {
      margin: 0 0 0.35rem 0;
      font-size: 0.8125rem;
      color: var(--text-secondary);
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }

    pre {
      margin: 0;
      background: var(--code-bg);
      border: 1px solid var(--code-border);
      border-radius: 6px;
      padding: 0.75rem;
      max-height: 200px;
      overflow: auto;
      font-size: 0.75rem;
    }

    .text-error {
      color: var(--danger);
    }

    .empty-list, .empty-detail {
      display: flex;
      align-items: center;
      justify-content: center;
      height: 100%;
      color: var(--text-muted);
      padding: 2rem;
      text-align: center;
    }
  `]
})
export class RequestInspectorComponent {
  inspector = inject(InspectorService);
  private api = inject(ApiService);
  private notify = inject(NotifyService);

  filterText = signal<string>('');
  errorsOnly = signal<boolean>(false);
  selectedEntry = signal<InspectorEntry | null>(null);

  readonly filteredEntries = computed(() => {
    const text = this.filterText().toLowerCase();
    const errOnly = this.errorsOnly();
    return this.inspector.entries().filter(entry => {
      if (errOnly && !entry.isError) return false;
      if (text && !entry.url.toLowerCase().includes(text) && !entry.method.toLowerCase().includes(text)) {
        return false;
      }
      return true;
    });
  });

  toggleReveal(entry: InspectorEntry): void {
    this.inspector.toggleReveal(entry.id);
  }

  shouldMask(entry: InspectorEntry): boolean {
    if (entry.revealed) return false;
    return this.inspector.globalMaskSecrets();
  }

  getDisplayHeaders(entry: InspectorEntry): Record<string, string> {
    return this.inspector.maskHeaders(entry.requestHeaders, this.shouldMask(entry));
  }

  getDisplayRequestBody(entry: InspectorEntry): any {
    return this.inspector.maskData(entry.requestBody, this.shouldMask(entry));
  }

  getDisplayResponseBody(entry: InspectorEntry): any {
    return this.inspector.maskData(entry.responseBody, this.shouldMask(entry));
  }

  copyCurl(entry: InspectorEntry): void {
    const curl = this.api.generateCurl(
      entry.method,
      entry.url,
      this.getDisplayHeaders(entry),
      this.getDisplayRequestBody(entry)
    );
    navigator.clipboard.writeText(curl);
    this.notify.toast('info', 'cURL command copied to clipboard');
  }

  copyResponse(entry: InspectorEntry): void {
    const jsonStr = JSON.stringify(this.getDisplayResponseBody(entry), null, 2);
    navigator.clipboard.writeText(jsonStr);
    this.notify.toast('info', 'Response JSON copied to clipboard');
  }
}
