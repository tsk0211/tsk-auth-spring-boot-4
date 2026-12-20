import { Feature } from '../feature.types';

export const FACTORS_FEATURES: Feature[] = [
  {
    id: 'M1',
    area: 'factors',
    title: 'List Enrolled Factors',
    description: 'Lists all enrolled MFA factors (TOTP, SMS, email, WebAuthn) for the user. Excludes cryptographic secrets.',
    guide: 'docs/guide/04-authentication.md',
    method: 'GET',
    path: '/v1/auth/accounts/{id}/factors',
    auth: 'bearer',
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      }
    ],
    fillFrom: {
      id: 'session.userId'
    },
    expect: [
      { status: [200], notes: 'Returns array of enrolled factors with IDs, types, and status' }
    ],
    source: 'auth-autoconfigure/.../FactorController.java'
  },
  {
    id: 'M2-start',
    area: 'factors',
    title: 'Start TOTP Factor Enrollment',
    description: 'Initiates TOTP enrollment. Returns the otpauth:// URI and base32 shared secret for QR code generation.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/accounts/{id}/factors',
    auth: 'bearer',
    needs: ['mfa.totp'],
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      }
    ],
    fillFrom: {
      id: 'session.userId'
    },
    headers: [
      {
        name: 'X-Step-Up-Code',
        label: 'Step-Up Code (only when the account already has a factor)',
        type: 'password',
        required: false
      }
    ],
    body: [
      {
        name: 'type',
        label: 'Factor Type',
        type: 'string',
        required: true,
        defaultValue: 'TOTP'
      },
      {
        name: 'label',
        label: 'Device Label',
        type: 'string',
        required: false,
        placeholder: 'My Authenticator App'
      }
    ],
    expect: [
      { status: [201], notes: 'Returns factor ID, otpauth URI, secret, and pending status' }
    ],
    source: 'auth-autoconfigure/.../FactorController.java'
  },
  {
    id: 'M2-confirm',
    area: 'factors',
    title: 'Confirm Factor with Proof',
    description: 'Submits the initial 6-digit TOTP code (or SMS/email code) to activate the factor. Returns one-time backup codes upon first factor activation.',
    guide: 'docs/guide/04-authentication.md',
    method: 'PATCH',
    path: '/v1/auth/accounts/{id}/factors/{factorId}',
    auth: 'bearer',
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      },
      {
        name: 'factorId',
        label: 'Factor ID',
        type: 'string',
        required: true
      }
    ],
    fillFrom: {
      id: 'session.userId'
    },
    body: [
      {
        name: 'proof',
        label: 'Verification Code',
        type: 'string',
        required: true,
        placeholder: '6-digit code'
      }
    ],
    expect: [
      { status: [200], notes: 'Factor activated; returns backupCodes on first enrollment' },
      { status: [400], notes: 'Invalid proof code' }
    ],
    gotchas: ['First activated factor generates and returns one-time backup codes'],
    source: 'auth-autoconfigure/.../FactorController.java'
  },
  {
    id: 'M3',
    area: 'factors',
    title: 'Enroll SMS MFA Factor',
    description: 'Enrolls a phone number for SMS one-time passcode verification.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/accounts/{id}/factors',
    auth: 'bearer',
    needs: ['mfa.sms'],
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      }
    ],
    fillFrom: {
      id: 'session.userId'
    },
    headers: [
      {
        name: 'X-Step-Up-Code',
        label: 'Step-Up Code (only when the account already has a factor)',
        type: 'password',
        required: false
      }
    ],
    body: [
      {
        name: 'type',
        label: 'Type',
        type: 'string',
        required: true,
        defaultValue: 'SMS'
      },
      {
        name: 'phone',
        label: 'Mobile Phone',
        type: 'string',
        required: true,
        placeholder: '+15551234567'
      }
    ],
    expect: [
      { status: [201], notes: 'Factor created pending confirmation' }
    ],
    gotchas: ['Requires host application to register an SMS sender implementation'],
    source: 'auth-provider-sms'
  },
  {
    id: 'M4',
    area: 'factors',
    title: 'Enroll Email MFA Factor',
    description: 'Enrolls an email address for MFA authentication challenges.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/accounts/{id}/factors',
    auth: 'bearer',
    needs: ['mfa.email', 'mail'],
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      }
    ],
    fillFrom: {
      id: 'session.userId'
    },
    headers: [
      {
        name: 'X-Step-Up-Code',
        label: 'Step-Up Code (only when the account already has a factor)',
        type: 'password',
        required: false
      }
    ],
    body: [
      {
        name: 'type',
        label: 'Type',
        type: 'string',
        required: true,
        defaultValue: 'EMAIL'
      },
      {
        name: 'address',
        label: 'Email Address',
        type: 'string',
        required: true,
        placeholder: 'alice@example.com'
      }
    ],
    expect: [
      { status: [201], notes: 'Factor created pending confirmation' },
      { status: [503], notes: 'Mail service unavailable' }
    ],
    source: 'auth-autoconfigure/.../FactorController.java'
  },
  {
    id: 'M5',
    area: 'factors',
    title: 'Enroll WebAuthn Passkey',
    description: 'Initiates WebAuthn registration, exchanging public key credential creation options with the browser WebAuthn API.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/accounts/{id}/factors',
    auth: 'bearer',
    needs: ['mfa.webauthn'],
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      }
    ],
    fillFrom: {
      id: 'session.userId'
    },
    headers: [
      {
        name: 'X-Step-Up-Code',
        label: 'Step-Up Code (only when the account already has a factor)',
        type: 'password',
        required: false
      }
    ],
    body: [
      {
        name: 'type',
        label: 'Type',
        type: 'string',
        required: true,
        defaultValue: 'WEBAUTHN'
      },
      {
        name: 'label',
        label: 'Passkey Label',
        type: 'string',
        required: false,
        placeholder: 'YubiKey 5C NFC'
      }
    ],
    expect: [
      { status: [201], notes: 'Returns WebAuthn PublicKeyCredentialCreationOptions' }
    ],
    source: 'auth-provider-webauthn'
  },
  {
    id: 'M6',
    area: 'factors',
    title: 'Delete Factor (Requires Step-Up)',
    description: 'Removes an enrolled authentication factor. Requires high-privilege step-up authorization header X-Step-Up-Code.',
    guide: 'docs/guide/04-authentication.md',
    method: 'DELETE',
    path: '/v1/auth/accounts/{id}/factors/{factorId}',
    auth: 'bearer',
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      },
      {
        name: 'factorId',
        label: 'Factor ID',
        type: 'string',
        required: true
      }
    ],
    fillFrom: {
      id: 'session.userId'
    },
    headers: [
      {
        name: 'X-Step-Up-Code',
        label: 'Step-Up Verification Code',
        type: 'password',
        required: true,
        description: 'Code from another factor to authorize destructive modification'
      }
    ],
    expect: [
      { status: [200, 204], notes: 'Factor deleted' },
      { status: [403], notes: 'Step-up code invalid or missing' }
    ],
    gotchas: ['Must provide X-Step-Up-Code header to prevent unverified factor removal'],
    source: 'auth-autoconfigure/.../FactorController.java'
  },
  {
    id: 'M6-challenge',
    area: 'factors',
    title: 'Request Step-Up Factor Challenge',
    description: 'Requests a one-time challenge to satisfy the X-Step-Up-Code requirement before removing a factor.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/accounts/{id}/factors/{factorId}/challenges',
    auth: 'bearer',
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      },
      {
        name: 'factorId',
        label: 'Factor ID to Challenge',
        type: 'string',
        required: true
      }
    ],
    fillFrom: {
      id: 'session.userId'
    },
    expect: [
      { status: [200], notes: 'Challenge dispatched' }
    ],
    source: 'auth-autoconfigure/.../FactorController.java'
  },
  {
    id: 'M7-list',
    area: 'factors',
    title: 'List Remaining Backup Codes',
    description: 'Returns the unused emergency backup codes. They get past the second factor, so this needs a current factor code (or a backup code) in the step-up header.',
    guide: 'docs/guide/04-authentication.md',
    method: 'GET',
    path: '/v1/auth/accounts/{id}/backupcodes',
    auth: 'bearer',
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      }
    ],
    fillFrom: {
      id: 'session.userId'
    },
    headers: [
      {
        name: 'X-Step-Up-Code',
        label: 'Step-Up Code',
        type: 'password',
        required: true
      }
    ],
    expect: [
      { status: [200], notes: 'Returns the unused backup codes (400 without the step-up header, 401 if it is wrong)' }
    ],
    source: 'auth-autoconfigure/.../FactorController.java'
  },
  {
    id: 'M7-regen',
    area: 'factors',
    title: 'Regenerate Backup Codes',
    description: 'Invalidates existing emergency codes and generates a fresh set. Requires step-up authorization.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/accounts/{id}/backupcodes',
    auth: 'bearer',
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      }
    ],
    fillFrom: {
      id: 'session.userId'
    },
    headers: [
      {
        name: 'X-Step-Up-Code',
        label: 'Step-Up Code',
        type: 'password',
        required: true
      }
    ],
    expect: [
      { status: [200], notes: 'Returns new array of backup codes' }
    ],
    source: 'auth-autoconfigure/.../FactorController.java'
  }
];
