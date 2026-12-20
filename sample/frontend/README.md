# tsk-auth Showcase Frontend

An Angular showcase and interactive learning console for the `tsk-auth` library, designed to demonstrate every library capability live against running backend services.

## Overview

The showcase UI is built with Angular 20 and provides:
1. **Dynamic Feature Catalog & Explorer**: Data-driven catalog (`src/app/catalog/catalog.data.ts`) supporting all auth endpoints with auto-generated typed schema forms, cURL preview generator, live response comparisons, and capability discovery gating.
2. **Interactive Guided Flows**:
   - Multi-step login wizard (`/auth/login`) with credential, factor selection, MFA challenges, and polling.
   - Account creation with password strength meter and live debounced username availability checks (`/auth/signup`).
   - Session manager (`/auth/sessions`) with browser cookie inspection, manual refresh demo, and logout lifetime demonstration.
   - Account Center (`/account`) with dynamic profile renderer, PATCH editor, and credential management.
   - Second Factor Management (`/factors`) with TOTP QR rendering, SMS/Email enrollment, WebAuthn passkey registration, and step-up authorization.
   - Password Recovery & Email Verification (`/recovery`).
   - Admin Console (`/admin`) with role-permission matrix, user management, relationship assignment, key rotation, and ABAC policies.
3. **Labs**:
   - **Authorization Lab (`/auth-lab`)**: Interactive permission probing and scenario runner demonstrating multi-user resource sharing and access revocation.
   - **Security Lab (`/security-lab`)**: Live demonstrations using isolated throwaway accounts for account lockout, enumeration resistance, CSRF protection on refresh, access token stateless lifetime, gateway header spoofing resistance, and sign-up flooding.
4. **Request Inspector**: Global in-memory HTTP ring buffer (capped at 200 entries) capturing every outgoing request, status, duration, with sensitive field masking and one-click cURL export.

## Architecture

- **Token Storage**: In-memory signals only (`AuthStore`). Tokens are never written to `localStorage` or `sessionStorage`.
- **Same-Origin Proxying**: Relative paths (`apiBase: ''`) with reverse proxying via `proxy.conf.json` in dev mode (port 4200) and `nginx.conf` in production/Docker. This preserves HttpOnly refresh cookies (`_rf`) and allows Angular's automated CSRF token handling (`X-XSRF-TOKEN`).
- **Single-Flight Refresh**: HTTP interceptor (`auth.interceptor.ts`) coordinates concurrent 401 retries using an RxJS Subject to prevent multiple refresh calls.
- **Modal & Notification Safety**: Encapsulated via `NotifyService` wrapping SweetAlert2. All server data is strictly HTML-escaped before rendering in alerts.
- **Capability Discovery**: `CapabilityService` probes `/v1/auth/providers`, factors, admin metadata, and authorization resources to display enabled/disabled state without hardcoding.

## Adding a Feature to the Catalog

To add a new endpoint or feature to the Explorer:
1. Open `src/app/catalog/features/<area>.features.ts` (or create a new feature list).
2. Define a `Feature` object specifying:
   - `id`: Unique identifier (e.g., `C6`, `D9`).
   - `area`: Area category (`Public`, `Auth`, `Account`, `Factors`, `Recovery`, `Admin`, `Business`).
   - `title`, `description`, `guide`: Documentation details.
   - `method`: HTTP verb (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`).
   - `path`: API path (use `{param}` for path variables).
   - `pathParams`, `queryParams`, `bodyFields`, `headers`: Schema fields for the dynamic form.
   - `expect`: Expected HTTP status codes and responses.
3. Include the feature array in `ALL_FEATURES` in `src/app/catalog/catalog.data.ts`.

## Running the Application

### Development Server
```bash
cd sample/frontend
npm install
npm start
```
App runs at `http://localhost:4200` and proxies API requests to `http://localhost:8090`.

### Running Tests
```bash
npm test -- --watch=false --browsers=ChromeHeadless
```

### Production Build
```bash
npm run build
```

### Boundary Verification
```bash
npm run check:boundary
```
