import { Feature } from '../feature.types';

export const ACCOUNT_FEATURES: Feature[] = [
  {
    id: 'C1',
    area: 'account',
    title: 'Get User Account Profile',
    description: 'Retrieves account profile for a given user ID. Sensitive fields marked with @Sensitive are excluded by the backend.',
    guide: 'docs/guide/04-authentication.md',
    method: 'GET',
    path: '/v1/auth/accounts/{id}',
    auth: 'bearer',
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true,
        placeholder: 'User ID'
      }
    ],
    fillFrom: {
      id: 'session.userId'
    },
    expect: [
      { status: [200], notes: 'Returns account profile object with base fields and dynamic custom attributes' },
      { status: [404], notes: 'Account not found' }
    ],
    gotchas: ['@Sensitive fields never appear in response payloads'],
    source: 'auth-autoconfigure/.../AccountController.java'
  },
  {
    id: 'C2',
    area: 'account',
    title: 'Edit User Account Profile',
    description: 'Updates mutable fields on the user account. Passing null clears an optional attribute.',
    guide: 'docs/guide/04-authentication.md',
    method: 'PATCH',
    path: '/v1/auth/accounts/{id}',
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
    body: [
      {
        name: 'username',
        label: 'New Username',
        type: 'string',
        required: false,
        placeholder: 'alice_new'
      },
      {
        name: 'phone',
        label: 'New Phone',
        type: 'string',
        required: false,
        placeholder: '+15550999'
      },
      {
        name: 'customFields',
        label: 'Custom Fields JSON',
        type: 'json',
        required: false,
        placeholder: '{"displayName": "Alice Wonderland"}'
      }
    ],
    expect: [
      { status: [200], notes: 'Account updated successfully' },
      { status: [400], notes: 'Field validation error' },
      { status: [409], notes: 'Username or email conflict' }
    ],
    source: 'auth-autoconfigure/.../AccountController.java'
  },
  {
    id: 'C3-password',
    area: 'account',
    title: 'Change Password',
    description: 'Updates account password. Requires providing the current valid password for verification.',
    guide: 'docs/guide/04-authentication.md',
    method: 'PUT',
    path: '/v1/auth/accounts/{id}/password',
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
    body: [
      {
        name: 'currentPassword',
        label: 'Current Password',
        type: 'password',
        required: true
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
      { status: [200, 204], notes: 'Password changed successfully' },
      { status: [400], notes: 'New password fails validation' },
      { status: [401], notes: 'Current password invalid' }
    ],
    source: 'auth-autoconfigure/.../AccountController.java'
  },
  {
    id: 'C3-pin',
    area: 'account',
    title: 'Change or Set PIN',
    description: 'Sets or changes numeric PIN credential on the account.',
    guide: 'docs/guide/04-authentication.md',
    method: 'PUT',
    path: '/v1/auth/accounts/{id}/pin',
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
    body: [
      {
        name: 'currentPin',
        label: 'Current PIN (if set)',
        type: 'password',
        required: false
      },
      {
        name: 'newPin',
        label: 'New Numeric PIN',
        type: 'password',
        required: true,
        placeholder: '4-8 numeric digits'
      }
    ],
    expect: [
      { status: [200, 204], notes: 'PIN updated successfully' }
    ],
    source: 'auth-autoconfigure/.../AccountController.java'
  },
  {
    id: 'C3-credentials-list',
    area: 'account',
    title: 'List User Credentials',
    description: 'Lists credential slots associated with the account without exposing secret values.',
    guide: 'docs/guide/04-authentication.md',
    method: 'GET',
    path: '/v1/auth/accounts/{id}/credentials',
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
      { status: [200], notes: 'Returns array of credential types (PASSWORD, PIN, etc.)' }
    ],
    source: 'auth-autoconfigure/.../AccountController.java'
  },
  {
    id: 'C3-credentials-add',
    area: 'account',
    title: 'Add Credential Slot',
    description: 'Adds an additional credential slot (e.g. secondary authentication method) to the account.',
    guide: 'docs/guide/04-authentication.md',
    method: 'POST',
    path: '/v1/auth/accounts/{id}/credentials',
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
    body: [
      {
        name: 'type',
        label: 'Credential Type',
        type: 'select',
        required: true,
        defaultValue: 'PIN',
        options: [
          { label: 'PIN', value: 'PIN' },
          { label: 'PASSWORD', value: 'PASSWORD' }
        ]
      },
      {
        name: 'value',
        label: 'Secret Value',
        type: 'password',
        required: true
      }
    ],
    expect: [
      { status: [201], notes: 'Credential slot created' }
    ],
    source: 'auth-autoconfigure/.../AccountController.java'
  },
  {
    id: 'C4',
    area: 'account',
    title: 'Request Email Change',
    description: 'Requests changing account email address. Sends a verification link/code to the new address.',
    guide: 'docs/guide/04-authentication.md',
    method: 'PUT',
    path: '/v1/auth/accounts/{id}/email',
    auth: 'bearer',
    needs: ['mail'],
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
    body: [
      {
        name: 'newEmail',
        label: 'New Email Address',
        type: 'string',
        required: true,
        placeholder: 'alice.new@example.com'
      },
      {
        name: 'password',
        label: 'Current Password',
        type: 'password',
        required: true
      }
    ],
    expect: [
      { status: [200, 202], notes: 'Verification dispatched to new email' },
      { status: [503], notes: 'Mail service unavailable or not configured' }
    ],
    gotchas: ['Requires mail sender configured; returns 503 if mail service is missing'],
    source: 'auth-autoconfigure/.../AccountController.java'
  },
  {
    id: 'C5',
    area: 'account',
    title: 'Delete Account (Soft Delete)',
    description: 'Soft-deletes the user account. Revokes active sessions and prevents subsequent sign-in.',
    guide: 'docs/guide/04-authentication.md',
    method: 'DELETE',
    path: '/v1/auth/accounts/{id}',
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
      { status: [200, 204], notes: 'Account soft deleted; login will no longer work' }
    ],
    gotchas: ['Soft delete only; record remains in storage with deleted status'],
    source: 'auth-autoconfigure/.../AccountController.java'
  }
];
