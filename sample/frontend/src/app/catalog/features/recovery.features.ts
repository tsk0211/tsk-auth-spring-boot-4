import { Feature } from '../feature.types';

export const RECOVERY_FEATURES: Feature[] = [
  {
    id: 'R1-request',
    area: 'recovery',
    title: 'Initiate Account Password Recovery',
    description: 'Requests a password recovery link or token. The API returns 200 regardless of whether the email exists, preventing enumeration.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/recoveries',
    auth: 'none',
    needs: ['mail'],
    body: [
      {
        name: 'email',
        label: 'Account Email',
        type: 'string',
        required: true,
        placeholder: 'alice@example.com'
      }
    ],
    expect: [
      { status: [200], notes: 'Always returns success message to avoid account enumeration' },
      { status: [503], notes: 'Mail service unavailable' }
    ],
    gotchas: ['Always answers with identical shape to prevent enumeration; resets all sessions on completion'],
    source: 'auth-autoconfigure/.../RecoveryController.java'
  },
  {
    id: 'R1-confirm',
    area: 'recovery',
    title: 'Complete Password Recovery',
    description: 'Submits recovery token with new password. Invalidates all active sessions for the user.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/recoveries/confirmations',
    auth: 'none',
    body: [
      {
        name: 'token',
        label: 'Recovery Token',
        type: 'string',
        required: true,
        placeholder: 'Token from emailed link'
      },
      {
        name: 'newPassword',
        label: 'New Password',
        type: 'password',
        required: true,
        placeholder: 'Min 8 chars, max 72 bytes'
      }
    ],
    expect: [
      { status: [200], notes: 'Password reset; all sessions ended' },
      { status: [400], notes: 'Token expired or invalid' }
    ],
    source: 'auth-autoconfigure/.../RecoveryController.java'
  },
  {
    id: 'R2-request',
    area: 'verification',
    title: 'Request Email Verification',
    description: 'Requests an email verification message for unverified accounts.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/verifications',
    auth: 'none',
    needs: ['mail'],
    body: [
      {
        name: 'email',
        label: 'Email to Verify',
        type: 'string',
        required: true,
        placeholder: 'alice@example.com'
      }
    ],
    expect: [
      { status: [200], notes: 'Verification dispatched' },
      { status: [503], notes: 'Mail service unavailable' }
    ],
    source: 'auth-autoconfigure/.../VerificationController.java'
  },
  {
    id: 'R2-confirm',
    area: 'verification',
    title: 'Confirm Email Verification',
    description: 'Confirms email verification via token or email plus code.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/verifications/confirmations',
    auth: 'none',
    body: [
      {
        name: 'token',
        label: 'Verification Token',
        type: 'string',
        required: false,
        placeholder: 'Token from email link'
      },
      {
        name: 'email',
        label: 'Email (if confirming via code)',
        type: 'string',
        required: false
      },
      {
        name: 'code',
        label: 'Verification Code (if confirming via code)',
        type: 'string',
        required: false
      }
    ],
    expect: [
      { status: [200], notes: 'Email verified successfully' }
    ],
    source: 'auth-autoconfigure/.../VerificationController.java'
  }
];
