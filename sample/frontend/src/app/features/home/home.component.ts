import { Component, inject, computed } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterLink } from '@angular/router';
import { CapabilityService } from '../../core/capability.service';
import { AuthStore } from '../../core/auth.store';
import { InspectorService } from '../../core/inspector.service';

@Component({
  selector: 'app-home',
  standalone: true,
  imports: [CommonModule, RouterLink],
  template: `
    <div class="home-container">
      <section class="hero-card">
        <h1>Welcome to the <code>tsk-auth</code> Showcase</h1>
        <p class="hero-subtitle">
          An interactive, data-driven learning and verification console demonstrating real-time authentication, authorization, session lifecycle, and security controls.
        </p>
        <div class="hero-actions">
          <a routerLink="/explorer" class="btn btn-primary">🚀 Launch Explorer</a>
          <a routerLink="/auth" class="btn btn-secondary">🔑 Sign In / Register</a>
          <a routerLink="/security-lab" class="btn btn-secondary">🛡️ Security Lab</a>
        </div>
      </section>

      <!-- System Capability Grid -->
      <section class="capabilities-section">
        <h2>System Capabilities (Live Probed)</h2>
        <div class="caps-grid">
          @for (item of capabilityList(); track item.key) {
            <div class="cap-tile" [class.cap-enabled]="item.enabled" [class.cap-disabled]="!item.enabled">
              <div class="cap-status-icon">{{ item.enabled ? '✅' : '⚪' }}</div>
              <div class="cap-info">
                <h3>{{ item.key }}</h3>
                <p>{{ item.hint }}</p>
                <code>{{ item.property }}</code>
              </div>
            </div>
          }
        </div>
      </section>

      <!-- Quick Steps -->
      <section class="checklist-section">
        <h2>Showcase Walkthrough</h2>
        <div class="checklist-grid">
          <div class="check-card">
            <span class="step-num">1</span>
            <h3>Register & Sign In</h3>
            <p>Create an account, submit passwords, and inspect cookies & CSRF tokens.</p>
            <a routerLink="/auth">Go to Auth Wizard →</a>
          </div>
          <div class="check-card">
            <span class="step-num">2</span>
            <h3>Enroll TOTP Factor</h3>
            <p>Scan live QR code with an authenticator app and save one-time backup codes.</p>
            <a routerLink="/factors">Go to MFA Factors →</a>
          </div>
          <div class="check-card">
            <span class="step-num">3</span>
            <h3>Run Security Lab</h3>
            <p>Demonstrate lockout, enumeration protection, token outliving logout, and CSRF refresh.</p>
            <a routerLink="/security-lab">Go to Security Lab →</a>
          </div>
        </div>
      </section>
    </div>
  `,
  styles: [`
    .home-container {
      display: flex;
      flex-direction: column;
      gap: 2rem;
    }

    .hero-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 12px;
      padding: 2.5rem 2rem;
      text-align: center;
      box-shadow: var(--shadow-sm);
    }

    .hero-card h1 {
      margin: 0 0 0.75rem 0;
      font-size: 2rem;
      letter-spacing: -0.03em;
    }

    .hero-subtitle {
      max-width: 700px;
      margin: 0 auto 1.5rem auto;
      color: var(--text-secondary);
      font-size: 1rem;
    }

    .hero-actions {
      display: flex;
      gap: 0.75rem;
      justify-content: center;
      flex-wrap: wrap;
    }

    .btn {
      padding: 0.6rem 1.25rem;
      border-radius: 6px;
      font-weight: 600;
      text-decoration: none;
    }

    .btn-primary { background: var(--primary); color: #fff; }
    .btn-secondary { background: var(--bg-subtle); color: var(--text-primary); border: 1px solid var(--border-color); }

    .capabilities-section h2, .checklist-section h2 {
      font-size: 1.25rem;
      margin: 0 0 1rem 0;
    }

    .caps-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
      gap: 1rem;
    }

    .cap-tile {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 1rem;
      display: flex;
      gap: 0.75rem;
    }

    .cap-tile.cap-disabled {
      opacity: 0.7;
      background: var(--bg-subtle);
    }

    .cap-info h3 {
      margin: 0 0 0.25rem 0;
      font-size: 0.9375rem;
    }

    .cap-info p {
      margin: 0 0 0.5rem 0;
      font-size: 0.8125rem;
      color: var(--text-secondary);
    }

    .cap-info code {
      font-size: 0.7rem;
      background: var(--code-bg);
      padding: 0.15rem 0.35rem;
      border-radius: 4px;
    }

    .checklist-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 1rem;
    }

    .check-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 1.25rem;
      position: relative;
    }

    .step-num {
      position: absolute;
      top: 1rem;
      right: 1rem;
      font-size: 1.5rem;
      font-weight: 800;
      color: var(--text-muted);
      opacity: 0.3;
    }

    .check-card h3 {
      margin: 0 0 0.5rem 0;
      font-size: 1rem;
    }

    .check-card p {
      margin: 0 0 1rem 0;
      font-size: 0.8125rem;
      color: var(--text-secondary);
    }

    .check-card a {
      font-size: 0.8125rem;
      font-weight: 600;
    }
  `]
})
export class HomeComponent {
  private capability = inject(CapabilityService);
  authStore = inject(AuthStore);
  inspector = inject(InspectorService);

  readonly capabilityList = computed(() => {
    const caps = this.capability.capabilities();
    return Object.entries(caps).map(([key, val]) => ({
      key,
      enabled: val.enabled,
      property: val.property,
      hint: val.hint
    }));
  });
}
