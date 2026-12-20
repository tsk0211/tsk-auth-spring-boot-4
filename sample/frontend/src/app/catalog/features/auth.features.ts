import { Feature } from '../feature.types';

export const AUTH_FEATURES: Feature[] = [
  {
    id: 'A1',
    area: 'auth',
    title: 'User Sign-Up (Registration)',
    description: 'Registers a new user account with email, password, optional username/phone, and dynamic custom profile fields.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/accounts',
    auth: 'none',
    body: [
      {
        name: 'email',
        label: 'Email',
        type: 'string',
        required: true,
        placeholder: 'alice@example.com',
        description: 'Account email (reserved domains like example.com may be rejected)'
      },
      {
        name: 'password',
        label: 'Password',
        type: 'password',
        required: true,
        placeholder: 'Minimum 8 characters',
        description: 'Plaintext password (8+ characters, max 72 UTF-8 bytes)'
      },
      {
        name: 'username',
        label: 'Username',
        type: 'string',
        required: false,
        placeholder: 'alice'
      },
      {
        name: 'phone',
        label: 'Phone number',
        type: 'string',
        required: false,
        placeholder: '+15550199'
      }
    ],
    expect: [
      { status: [201], notes: 'User created; returns userId, email, username' },
      { status: [400], notes: 'Validation error (errors object by field)' },
      { status: [409], notes: 'Duplicate email or username' }
    ],
    gotchas: ['Reserved domains like example.com may be rejected depending on configuration'],
    source: 'auth-autoconfigure/.../AccountController.java'
  },
  {
    id: 'A2-start',
    area: 'auth',
    title: 'Start Login Flow',
    description: 'Initiates a login transaction by identifier (email or username). Returns an opaque login ID and the required next step.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/sessions',
    auth: 'none',
    body: [
      {
        name: 'identifier',
        label: 'Identifier (Email or Username)',
        type: 'string',
        required: true,
        placeholder: 'alice@example.com'
      },
      {
        name: 'method',
        label: 'Auth Method',
        type: 'select',
        required: false,
        defaultValue: 'PASSWORD',
        options: [
          { label: 'PASSWORD', value: 'PASSWORD' },
          { label: 'PIN', value: 'PIN' }
        ]
      }
    ],
    expect: [
      { status: [201], notes: 'Returns {id: "ls...", status: "pending", next: "PASSWORD"}' }
    ],
    gotchas: ['Returns 201 with identical shape even for unknown identifiers to prevent enumeration'],
    source: 'auth-autoconfigure/.../SessionController.java'
  },
  {
    id: 'A2-factor',
    area: 'auth',
    title: 'Submit Authentication Factor',
    description: 'Submits credentials or MFA proofs against a pending login ID. Transitions the session to active or prompts for second factor.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/sessions/{loginId}/factors',
    auth: 'none',
    pathParams: [
      {
        name: 'loginId',
        label: 'Login ID',
        type: 'string',
        required: true,
        placeholder: 'ls_...'
      }
    ],
    fillFrom: {
      loginId: 'pendingLogin.loginId'
    },
    body: [
      {
        name: 'value',
        label: 'Factor Value (Password or Code)',
        type: 'password',
        required: true,
        description: 'Password string, TOTP code, or SMS/email verification token'
      },
      {
        name: 'type',
        label: 'Factor Type',
        type: 'select',
        required: false,
        defaultValue: 'PASSWORD',
        options: [
          { label: 'PASSWORD', value: 'PASSWORD' },
          { label: 'TOTP', value: 'TOTP' },
          { label: 'SMS', value: 'SMS' },
          { label: 'EMAIL', value: 'EMAIL' },
          { label: 'BACKUP_CODE', value: 'BACKUP_CODE' },
          { label: 'PIN', value: 'PIN' }
        ]
      },
      {
        name: 'factorId',
        label: 'Factor ID',
        type: 'string',
        required: false,
        placeholder: 'Required for specific MFA factors'
      },
      {
        name: 'rememberMe',
        label: 'Remember Me',
        type: 'boolean',
        required: false,
        defaultValue: false
      }
    ],
    expect: [
      { status: [201], notes: 'Active session: returns accessToken, sessionId, user info, sets cookies' },
      { status: [200], notes: 'MFA required: returns factors array and challenge' },
      { status: [401], notes: 'Invalid credentials or account locked' }
    ],
    gotchas: ['Sets HttpOnly _rf cookie, _sid cookie, and XSRF-TOKEN cookie'],
    source: 'auth-autoconfigure/.../SessionController.java'
  },
  {
    id: 'A2-challenge',
    area: 'auth',
    title: 'Request Login Factor Challenge',
    description: 'Dispatches an out-of-band challenge (SMS, email, or WebAuthn options) for a factor in a pending MFA login.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/sessions/{loginId}/challenges',
    auth: 'none',
    pathParams: [
      {
        name: 'loginId',
        label: 'Login ID',
        type: 'string',
        required: true
      }
    ],
    body: [
      {
        name: 'factorId',
        label: 'Factor ID',
        type: 'string',
        required: true,
        placeholder: 'ID of enrolled factor to challenge'
      }
    ],
    expect: [
      { status: [200], notes: 'Challenge issued (SMS/email sent or WebAuthn challenge generated)' }
    ],
    source: 'auth-autoconfigure/.../SessionController.java'
  },
  {
    id: 'A2-poll',
    area: 'auth',
    title: 'Poll Pending Login State',
    description: 'Polls the status of an ongoing login flow (e.g. while awaiting out-of-band email link confirmation).',
    guide: 'docs/guide/04-authentication.md',
    method: 'GET',
    path: '/v1/auth/sessions/{loginId}',
    auth: 'none',
    pathParams: [
      {
        name: 'loginId',
        label: 'Login ID',
        type: 'string',
        required: true
      }
    ],
    expect: [
      { status: [200], notes: 'Pending session info ({status: "pending"})' },
      { status: [410], notes: 'Login finished, expired, or unknown' }
    ],
    source: 'auth-autoconfigure/.../SessionController.java'
  },
  {
    id: 'A4',
    area: 'sessions',
    title: 'Refresh Access Token',
    description: 'Exchanges the HttpOnly refresh token cookie for a fresh short-lived JWT access token. Requires matching X-XSRF-TOKEN header.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/sessions/{sessionId}/tokens',
    auth: 'refresh-cookie',
    pathParams: [
      {
        name: 'sessionId',
        label: 'Session ID',
        type: 'string',
        required: true,
        placeholder: 'Current active session ID'
      }
    ],
    fillFrom: {
      sessionId: 'session.sessionId'
    },
    headers: [
      {
        name: 'X-XSRF-TOKEN',
        label: 'CSRF Token Header',
        type: 'string',
        required: true,
        placeholder: 'Value from XSRF-TOKEN cookie'
      }
    ],
    expect: [
      { status: [200], notes: 'Returns new accessToken and expiresInMs' },
      { status: [401, 403], notes: 'Refused if refresh cookie missing or CSRF header invalid' }
    ],
    gotchas: ['Must send X-XSRF-TOKEN matching cookie; refused without it'],
    source: 'auth-autoconfigure/.../SessionController.java'
  },
  {
    id: 'A5-list',
    area: 'sessions',
    title: 'List Active Sessions',
    description: 'Lists all active concurrent sessions for the authenticated user with metadata like IP, user agent, and creation time.',
    guide: 'docs/guide/04-authentication.md',
    method: 'GET',
    path: '/v1/auth/sessions',
    auth: 'bearer',
    expect: [
      { status: [200], notes: 'Returns array of active user sessions' }
    ],
    source: 'auth-autoconfigure/.../SessionController.java'
  },
  {
    id: 'A5-delete-one',
    area: 'sessions',
    title: 'Revoke Specific Session',
    description: 'Terminates a specific user session by its ID, preventing future token refreshes.',
    guide: 'docs/guide/04-authentication.md',
    method: 'DELETE',
    path: '/v1/auth/sessions/{sessionId}',
    auth: 'bearer',
    pathParams: [
      {
        name: 'sessionId',
        label: 'Session ID to Revoke',
        type: 'string',
        required: true
      }
    ],
    expect: [
      { status: [200, 204], notes: 'Session revoked successfully' }
    ],
    source: 'auth-autoconfigure/.../SessionController.java'
  },
  {
    id: 'A5-delete-all',
    area: 'sessions',
    title: 'Revoke All Sessions (Global Logout)',
    description: 'Revokes all active sessions for the current user across all browsers and devices.',
    guide: 'docs/guide/04-authentication.md',
    method: 'DELETE',
    path: '/v1/auth/sessions',
    auth: 'bearer',
    expect: [
      { status: [200, 204], notes: 'All sessions revoked' }
    ],
    source: 'auth-autoconfigure/.../SessionController.java'
  },
  {
    id: 'A5-delete-others',
    area: 'sessions',
    title: 'Revoke Other Sessions (Keep Current)',
    description: 'Revokes all concurrent sessions belonging to the user except the currently active one.',
    guide: 'docs/guide/04-authentication.md',
    method: 'DELETE',
    path: '/v1/auth/sessions',
    auth: 'bearer',
    query: [
      {
        name: 'exclude',
        label: 'Exclude',
        type: 'string',
        required: true,
        defaultValue: 'current'
      }
    ],
    expect: [
      { status: [200, 204], notes: 'All other sessions revoked; current session remains active' }
    ],
    source: 'auth-autoconfigure/.../SessionController.java'
  },
  {
    id: 'A7',
    area: 'auth',
    title: 'Social Identity Provider Authorization',
    description: 'Navigates to third-party OAuth2 authorization URL (e.g. Google) to commence social sign-on.',
    guide: 'docs/guide/04-authentication.md',
    method: 'GET',
    path: '/oauth2/authorization/{id}',
    auth: 'none',
    needs: ['oauth.google'],
    pathParams: [
      {
        name: 'id',
        label: 'Provider ID',
        type: 'string',
        required: true,
        defaultValue: 'google'
      }
    ],
    expect: [
      { status: [302], notes: 'Redirects browser to provider OAuth consent page' }
    ],
    source: 'Spring Security OAuth2 Client'
  }
];
