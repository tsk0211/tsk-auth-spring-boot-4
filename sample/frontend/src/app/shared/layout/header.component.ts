import { Component, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterLink, RouterLinkActive } from '@angular/router';
import { AuthStore } from '../../core/auth.store';
import { ThemeService } from '../../core/theme.service';
import { InspectorService } from '../../core/inspector.service';
import { NotifyService } from '../../core/notify.service';
import { ApiService } from '../../core/api.service';

@Component({
  selector: 'app-header',
  standalone: true,
  imports: [CommonModule, RouterLink, RouterLinkActive],
  template: `
    <header class="app-header">
      <div class="header-main">
        <div class="brand">
          <a routerLink="/" class="brand-link">
            <span class="brand-badge">TSK</span>
            <span class="brand-name">Auth Showcase</span>
          </a>
        </div>

        <nav class="nav-links" aria-label="Main Navigation">
          <a routerLink="/" routerLinkActive="active" [routerLinkActiveOptions]="{exact: true}">Home</a>
          <a routerLink="/explorer" routerLinkActive="active">Explorer</a>
          <a routerLink="/auth/login" routerLinkActive="active">Sign in</a>
          <a routerLink="/auth/sessions" routerLinkActive="active">Sessions</a>
          <a routerLink="/account" routerLinkActive="active">Account</a>
          <a routerLink="/factors" routerLinkActive="active">Factors</a>
          <a routerLink="/recovery" routerLinkActive="active">Recovery</a>
          <a routerLink="/admin" routerLinkActive="active">Admin</a>
          <a routerLink="/auth-lab" routerLinkActive="active">Authz Lab</a>
          <a routerLink="/security-lab" routerLinkActive="active">Security Lab</a>
          <a routerLink="/limits" routerLinkActive="active">Limits</a>
          <a routerLink="/settings" routerLinkActive="active">Settings</a>
        </nav>

        <div class="header-actions">
          <!-- Session Badge -->
          @if (authStore.isAuthenticated()) {
            <div class="session-badge" title="Authenticated Session">
              <span class="status-dot"></span>
              <span class="user-id">{{ authStore.user()?.email || authStore.user()?.userId }}</span>
              @if (authStore.user()?.role) {
                <span class="role-pill">{{ authStore.user()?.role }}</span>
              }
              <span class="expiry-timer" [class.expiring-soon]="authStore.remainingSeconds() < 60">
                ⏳ {{ authStore.remainingSeconds() }}s
              </span>
              <button type="button" class="btn-logout" (click)="logout()" title="Sign Out">✕</button>
            </div>
          } @else {
            <div class="guest-badge" title="Unauthenticated guest">
              <span class="guest-dot"></span>
              <span>Guest</span>
            </div>
          }

          <!-- Theme Toggle -->
          <button 
            type="button" 
            class="btn-icon" 
            (click)="themeService.toggleTheme()" 
            [title]="themeService.theme() === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'"
            aria-label="Toggle theme"
          >
            {{ themeService.theme() === 'dark' ? '☀️' : '🌙' }}
          </button>

          <!-- Inspector Toggle -->
          <button 
            type="button" 
            class="btn-inspector" 
            (click)="inspector.toggleOpen()"
            title="Toggle Request Inspector"
          >
            <span>📡 Inspector</span>
            @if (inspector.entries().length > 0) {
              <span class="badge-count">{{ inspector.entries().length }}</span>
            }
            @if (inspector.errorCount() > 0) {
              <span class="badge-error">{{ inspector.errorCount() }}</span>
            }
          </button>
        </div>
      </div>
    </header>
  `,
  styles: [`
    .app-header {
      background: var(--bg-surface);
      border-bottom: 1px solid var(--border-color);
      position: sticky;
      top: 0;
      z-index: 100;
    }

    .header-main {
      max-width: 1440px;
      margin: 0 auto;
      padding: 0.5rem 1rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      flex-wrap: wrap;
    }

    .brand-link {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      font-weight: 700;
      color: var(--text-primary);
      text-decoration: none;
    }

    .brand-badge {
      background: var(--primary);
      color: #fff;
      font-size: 0.75rem;
      font-weight: 800;
      padding: 0.15rem 0.4rem;
      border-radius: 4px;
    }

    .brand-name {
      font-size: 1.1rem;
      letter-spacing: -0.02em;
    }

    .nav-links {
      display: flex;
      gap: 0.25rem;
      overflow-x: auto;
      padding: 0.25rem 0;
    }

    .nav-links a {
      color: var(--text-secondary);
      text-decoration: none;
      font-size: 0.8125rem;
      font-weight: 500;
      padding: 0.35rem 0.65rem;
      border-radius: 6px;
      transition: all 0.15s;
      white-space: nowrap;
    }

    .nav-links a:hover {
      background: var(--bg-subtle);
      color: var(--text-primary);
    }

    .nav-links a.active {
      background: var(--primary-subtle);
      color: var(--primary);
      font-weight: 600;
    }

    .header-actions {
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }

    .session-badge {
      display: flex;
      align-items: center;
      gap: 0.4rem;
      background: var(--bg-subtle);
      border: 1px solid var(--border-color);
      padding: 0.2rem 0.5rem;
      border-radius: 999px;
      font-size: 0.75rem;
    }

    .guest-badge {
      display: flex;
      align-items: center;
      gap: 0.35rem;
      background: var(--bg-subtle);
      border: 1px solid var(--border-subtle);
      padding: 0.2rem 0.5rem;
      border-radius: 999px;
      font-size: 0.75rem;
      color: var(--text-muted);
    }

    .status-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--success);
    }

    .guest-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--text-muted);
    }

    .role-pill {
      background: var(--primary);
      color: #fff;
      font-size: 0.65rem;
      font-weight: 700;
      padding: 0.05rem 0.35rem;
      border-radius: 3px;
      text-transform: uppercase;
    }

    .expiry-timer {
      font-family: var(--font-mono);
      font-size: 0.7rem;
      color: var(--text-secondary);
    }

    .expiring-soon {
      color: var(--danger);
      font-weight: 700;
      animation: pulse 1s infinite;
    }

    @keyframes pulse {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.5; }
    }

    .btn-logout {
      background: transparent;
      border: none;
      color: var(--text-muted);
      cursor: pointer;
      padding: 0 0.2rem;
      font-weight: 700;
    }

    .btn-logout:hover {
      color: var(--danger);
    }

    .btn-icon {
      background: var(--bg-subtle);
      border: 1px solid var(--border-color);
      border-radius: 6px;
      padding: 0.3rem 0.5rem;
      cursor: pointer;
    }

    .btn-inspector {
      display: flex;
      align-items: center;
      gap: 0.35rem;
      background: var(--bg-subtle);
      border: 1px solid var(--border-color);
      color: var(--text-primary);
      border-radius: 6px;
      padding: 0.3rem 0.65rem;
      font-size: 0.75rem;
      font-weight: 500;
      cursor: pointer;
    }

    .btn-inspector:hover {
      background: var(--bg-active);
    }

    .badge-count {
      background: var(--bg-active);
      padding: 0.05rem 0.35rem;
      border-radius: 999px;
      font-size: 0.7rem;
    }

    .badge-error {
      background: var(--danger);
      color: #fff;
      padding: 0.05rem 0.35rem;
      border-radius: 999px;
      font-size: 0.7rem;
      font-weight: 700;
    }
  `]
})
export class HeaderComponent {
  authStore = inject(AuthStore);
  themeService = inject(ThemeService);
  inspector = inject(InspectorService);
  private api = inject(ApiService);
  private notify = inject(NotifyService);

  async logout(): Promise<void> {
    const confirmed = await this.notify.confirm({
      title: 'Sign out?',
      text: 'Do you want to log out of this device?',
      confirmText: 'Sign out',
      danger: true
    });

    if (confirmed) {
      const sessionId = this.authStore.sessionId();
      if (sessionId) {
        try {
          await this.api.delete(`/v1/auth/sessions/${sessionId}`);
        } catch {
          // Ignore
        }
      }
      this.authStore.clearSession();
      this.notify.toast('info', 'Logged out successfully');
    }
  }
}
