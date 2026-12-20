import { Component } from '@angular/core';
import { CommonModule } from '@angular/common';

interface LimitEntry {
  category: string;
  what: string;
  workaround: string;
  guide: string;
}

const LIMITS: LimitEntry[] = [
  { category: 'Rate limiting', what: 'The library does not rate-limit sign-up or general API calls', workaround: 'Add rate limiting at your API gateway or reverse proxy (e.g. nginx limit_req)', guide: 'docs/guide/01-overview.md' },
  { category: 'Sessions', what: 'Access tokens cannot be revoked before expiry (stateless JWT)', workaround: 'Keep the access-token TTL short; use refresh tokens for longevity. The library ends refresh on logout.', guide: 'docs/guide/04-sessions.md' },
  { category: 'Social login', what: 'No built-in OAuth2 provider; requires Spring Security OAuth2 Client on the classpath and provider config', workaround: 'Add spring-boot-starter-oauth2-client and configure provider in application.yml', guide: 'docs/guide/07-social-login.md' },
  { category: 'Email', what: 'No mail sender included; auth-mailer is a separate optional module', workaround: 'Add auth-mailer dependency and configure mail properties', guide: 'docs/guide/03-configuration.md' },
  { category: 'WebAuthn', what: 'WebAuthn requires HTTPS (or localhost) and specific rp-id / origins configuration', workaround: 'Configure tsk.auth.webauthn.rp-id and origins; serve over HTTPS in production', guide: 'docs/guide/06-factors.md' },
  { category: 'Authorization storage', what: 'Authorization (relationships/policies) requires a storage adapter; none is auto-configured', workaround: 'Implement and register an AuthorizationRepository bean', guide: 'docs/guide/08-authorization.md' },
  { category: 'Password policy', what: 'No configurable password policy (length, complexity) beyond the minimum', workaround: 'Validate in your application before calling the library, or subclass the validator', guide: 'docs/guide/03-configuration.md' },
  { category: 'Audit log', what: 'No built-in audit log for security events', workaround: 'Subscribe to Spring application events published by the library, or use your own AOP layer', guide: 'docs/guide/01-overview.md' },
  { category: 'Multi-tenancy', what: 'Single tenant by default; no built-in tenant isolation', workaround: 'Use resource-scoped relationships to model tenancy in the authorization engine', guide: 'docs/guide/08-authorization.md' },
  { category: 'Sign-up flood', what: 'No limit on account creation; anyone can create accounts in bulk', workaround: 'Rate-limit sign-up at the gateway; use CAPTCHA; monitor for abuse', guide: 'docs/guide/01-overview.md' },
];

@Component({
  selector: 'app-limits',
  standalone: true,
  imports: [CommonModule],
  template: `
<div class="page-container">
  <h2>Library limits</h2>
  <p style="color:var(--text-muted);max-width:640px">
    The tsk-auth library is a solid foundation, not a complete SaaS auth platform.
    The following features are intentionally <strong>not</strong> included, with the recommended workaround for each.
  </p>
  <div class="card">
    <div class="card-body" style="padding:0">
      <table class="data-table" style="width:100%">
        <thead><tr><th>Category</th><th>Not available</th><th>Workaround</th><th>Guide</th></tr></thead>
        <tbody>
          @for (l of limits; track l.what) {
            <tr>
              <td><strong>{{ l.category }}</strong></td>
              <td>{{ l.what }}</td>
              <td>{{ l.workaround }}</td>
              <td><code style="font-size:.75rem">{{ l.guide }}</code></td>
            </tr>
          }
        </tbody>
      </table>
    </div>
  </div>
</div>
  `,
})
export class LimitsComponent {
  limits = LIMITS;
}
