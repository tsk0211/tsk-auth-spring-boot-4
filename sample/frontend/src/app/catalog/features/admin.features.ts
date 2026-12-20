import { Feature } from '../feature.types';

export const ADMIN_FEATURES: Feature[] = [
  {
    id: 'D1',
    area: 'admin',
    title: 'Admin Metadata (Role & Permission Matrix)',
    description: 'Retrieves all system roles, registered permissions, and their mapping matrix. Restricted to administrators.',
    guide: 'docs/guide/05-authorization.md',
    method: 'GET',
    path: '/v1/auth/admin/metadata',
    auth: 'admin',
    needs: ['admin'],
    expect: [
      { status: [200], notes: 'Returns roles, permissions, and matrix' },
      { status: [403], notes: 'Denied for non-admin callers' }
    ],
    source: 'auth-autoconfigure/.../AdminController.java'
  },
  {
    id: 'D2',
    area: 'admin',
    title: 'Create System Role',
    description: 'Creates a custom role from known permissions. Enforces naming rules (OWNER is reserved; you can only grant permissions you hold).',
    guide: 'docs/guide/05-authorization.md',
    method: 'POST',
    path: '/v1/auth/admin/roles',
    auth: 'admin',
    needs: ['admin'],
    body: [
      {
        name: 'name',
        label: 'Role Name',
        type: 'string',
        required: true,
        placeholder: 'e.g. EDITOR, AUDITOR'
      },
      {
        name: 'permissions',
        label: 'Permissions List',
        type: 'json',
        required: true,
        defaultValue: ['item:read'],
        placeholder: '["item:read", "item:write"]'
      }
    ],
    expect: [
      { status: [201], notes: 'Role created' },
      { status: [400], notes: 'Invalid role name or permission' },
      { status: [403], notes: 'Attempted to grant permissions not held by caller' }
    ],
    gotchas: ['OWNER is reserved; can only grant permissions currently held'],
    source: 'auth-autoconfigure/.../AdminController.java'
  },
  {
    id: 'D3-list',
    area: 'admin',
    title: 'List Users with Paging & Search',
    description: 'Lists user accounts with pagination, filter, and account status (active, suspended, deleted).',
    guide: 'docs/guide/04-authentication.md',
    method: 'GET',
    path: '/v1/auth/admin/users',
    auth: 'admin',
    needs: ['admin'],
    query: [
      {
        name: 'page',
        label: 'Page',
        type: 'number',
        required: false,
        defaultValue: 0
      },
      {
        name: 'size',
        label: 'Page Size',
        type: 'number',
        required: false,
        defaultValue: 20
      },
      {
        name: 'search',
        label: 'Search Query',
        type: 'string',
        required: false,
        placeholder: 'Email or username'
      }
    ],
    expect: [
      { status: [200], notes: 'Returns paged list of users' }
    ],
    source: 'auth-autoconfigure/.../AdminController.java'
  },
  {
    id: 'D3-status',
    area: 'admin',
    title: 'Update User Account Status',
    description: 'Changes user status (ACTIVE, SUSPENDED, DELETED) to temporarily block or restore access.',
    guide: 'docs/guide/04-authentication.md',
    method: 'PUT',
    path: '/v1/auth/admin/users/{id}/status',
    auth: 'admin',
    needs: ['admin'],
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      }
    ],
    body: [
      {
        name: 'status',
        label: 'New Status',
        type: 'select',
        required: true,
        defaultValue: 'ACTIVE',
        options: [
          { label: 'ACTIVE', value: 'ACTIVE' },
          { label: 'SUSPENDED', value: 'SUSPENDED' },
          { label: 'DELETED', value: 'DELETED' }
        ]
      }
    ],
    expect: [
      { status: [200, 204], notes: 'User status updated' }
    ],
    source: 'auth-autoconfigure/.../AdminController.java'
  },
  {
    id: 'D3-delete',
    area: 'admin',
    title: 'Admin Delete User Account',
    description: 'Administratively soft-deletes a user account and terminates all sessions.',
    guide: 'docs/guide/04-authentication.md',
    method: 'DELETE',
    path: '/v1/auth/admin/users/{id}',
    auth: 'admin',
    needs: ['admin'],
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      }
    ],
    expect: [
      { status: [200, 204], notes: 'User deleted' }
    ],
    source: 'auth-autoconfigure/.../AdminController.java'
  },
  {
    id: 'D4-grant',
    area: 'admin',
    title: 'Grant User Role or ReBAC Relationship',
    description: 'Grants a global role or resource-scoped relationship (type and ID, effect ALLOW/DENY) to a user.',
    guide: 'docs/guide/05-authorization.md',
    method: 'POST',
    path: '/v1/auth/admin/users/{id}/relationships',
    auth: 'admin',
    needs: ['admin'],
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      }
    ],
    body: [
      {
        name: 'role',
        label: 'Role Name',
        type: 'string',
        required: true,
        placeholder: 'e.g. VIEWER, EDITOR'
      },
      {
        name: 'resourceType',
        label: 'Resource Type (optional for global)',
        type: 'string',
        required: false,
        placeholder: 'e.g. document, workspace'
      },
      {
        name: 'resourceId',
        label: 'Resource ID (optional for global)',
        type: 'string',
        required: false,
        placeholder: 'e.g. doc-123'
      },
      {
        name: 'effect',
        label: 'Effect',
        type: 'select',
        required: false,
        defaultValue: 'ALLOW',
        options: [
          { label: 'ALLOW', value: 'ALLOW' },
          { label: 'DENY', value: 'DENY' }
        ]
      }
    ],
    expect: [
      { status: [201], notes: 'Relationship created' },
      { status: [403], notes: 'Cannot grant OWNER or exceed own privileges' }
    ],
    gotchas: ['No self-grant; cannot grant beyond caller authority; cannot grant OWNER'],
    source: 'auth-autoconfigure/.../AdminController.java'
  },
  {
    id: 'D4-revoke',
    area: 'admin',
    title: 'Revoke Relationship',
    description: 'Revokes a user relationship or scoped role assignment.',
    guide: 'docs/guide/05-authorization.md',
    method: 'DELETE',
    path: '/v1/auth/admin/users/{id}/relationships/{relationshipId}',
    auth: 'admin',
    needs: ['admin'],
    pathParams: [
      {
        name: 'id',
        label: 'User ID',
        type: 'string',
        required: true
      },
      {
        name: 'relationshipId',
        label: 'Relationship ID',
        type: 'string',
        required: true
      }
    ],
    expect: [
      { status: [200, 204], notes: 'Relationship revoked' }
    ],
    source: 'auth-autoconfigure/.../AdminController.java'
  },
  {
    id: 'D5-rotate',
    area: 'admin',
    title: 'Rotate Token Signing Keys',
    description: 'Generates a new asymmetric RSA signing key pair for JWT token generation. The new key appears in JWKS.',
    guide: 'docs/guide/06-gateway.md',
    method: 'POST',
    path: '/v1/auth/admin/signingkeys',
    auth: 'admin',
    needs: ['admin'],
    expect: [
      { status: [200, 201], notes: 'New signing key generated and set as primary' }
    ],
    source: 'auth-autoconfigure/.../AdminController.java'
  },
  {
    id: 'D6',
    area: 'authz',
    title: 'Discover Registered Resource Types',
    description: 'Queries resource types recognized by the authorization system.',
    guide: 'docs/guide/05-authorization.md',
    method: 'GET',
    path: '/v1/auth/authorization/resources',
    auth: 'bearer',
    expect: [
      { status: [200], notes: 'Array of registered resource type names' }
    ],
    source: 'auth-autoconfigure/.../AuthorizationController.java'
  },
  {
    id: 'D7-list',
    area: 'authz',
    title: 'List ABAC Policies',
    description: 'Lists Attribute-Based Access Control policies configured in the system.',
    guide: 'docs/guide/05-authorization.md',
    method: 'GET',
    path: '/v1/auth/authorization/policies',
    auth: 'admin',
    needs: ['policy'],
    expect: [
      { status: [200], notes: 'Array of ABAC policy definitions' }
    ],
    source: 'auth-autoconfigure/.../PolicyAdminController.java'
  },
  {
    id: 'D7-create',
    area: 'authz',
    title: 'Create ABAC Policy',
    description: 'Creates a dynamic attribute-based access policy.',
    guide: 'docs/guide/05-authorization.md',
    method: 'POST',
    path: '/v1/auth/authorization/policies',
    auth: 'admin',
    needs: ['policy'],
    body: [
      {
        name: 'name',
        label: 'Policy Name',
        type: 'string',
        required: true,
        placeholder: 'e.g. WorkingHoursOnly'
      },
      {
        name: 'description',
        label: 'Description',
        type: 'string',
        required: false,
        placeholder: 'Enforce access only during business hours'
      },
      {
        name: 'effect',
        label: 'Effect',
        type: 'select',
        required: true,
        defaultValue: 'ALLOW',
        options: [
          { label: 'ALLOW', value: 'ALLOW' },
          { label: 'DENY', value: 'DENY' }
        ]
      },
      {
        name: 'expression',
        label: 'SpEL / Condition Expression',
        type: 'string',
        required: true,
        placeholder: 'attributes.department == "Engineering"'
      }
    ],
    expect: [
      { status: [201], notes: 'Policy created' },
      { status: [400], notes: 'Invalid policy syntax' }
    ],
    source: 'auth-autoconfigure/.../PolicyAdminController.java'
  },
  {
    id: 'D7-validate',
    area: 'authz',
    title: 'Validate Policy Syntax',
    description: 'Validates policy condition expressions before activation.',
    guide: 'docs/guide/05-authorization.md',
    method: 'POST',
    path: '/v1/auth/authorization/policies/{id}/validations',
    auth: 'admin',
    needs: ['policy'],
    pathParams: [
      {
        name: 'id',
        label: 'Policy ID',
        type: 'string',
        required: true
      }
    ],
    expect: [
      { status: [200], notes: 'Validation result ({valid: true/false})' }
    ],
    source: 'auth-autoconfigure/.../PolicyAdminController.java'
  },
  {
    id: 'D7-simulate',
    area: 'authz',
    title: 'Simulate ABAC Policy Decision',
    description: 'Evaluates policy rules against hypothetical user and resource attributes to test authorization outcomes without side effects.',
    guide: 'docs/guide/05-authorization.md',
    method: 'POST',
    path: '/v1/auth/authorization/policies/{id}/simulations',
    auth: 'admin',
    needs: ['policy'],
    pathParams: [
      {
        name: 'id',
        label: 'Policy ID',
        type: 'string',
        required: true
      }
    ],
    body: [
      {
        name: 'subjectAttributes',
        label: 'Subject Attributes JSON',
        type: 'json',
        required: true,
        defaultValue: { department: 'Engineering', clearance: 3 }
      },
      {
        name: 'resourceAttributes',
        label: 'Resource Attributes JSON',
        type: 'json',
        required: false,
        defaultValue: { classification: 'internal' }
      }
    ],
    expect: [
      { status: [200], notes: 'Simulation output: allowed / denied and matching rule' }
    ],
    source: 'auth-autoconfigure/.../PolicyAdminController.java'
  },
  {
    id: 'D7-status',
    area: 'authz',
    title: 'Change Policy Status (Active/Disabled)',
    description: 'Toggles policy status between ACTIVE and DISABLED.',
    guide: 'docs/guide/05-authorization.md',
    method: 'PUT',
    path: '/v1/auth/authorization/policies/{id}/status',
    auth: 'admin',
    needs: ['policy'],
    pathParams: [
      {
        name: 'id',
        label: 'Policy ID',
        type: 'string',
        required: true
      }
    ],
    body: [
      {
        name: 'status',
        label: 'Status',
        type: 'select',
        required: true,
        defaultValue: 'ACTIVE',
        options: [
          { label: 'ACTIVE', value: 'ACTIVE' },
          { label: 'DISABLED', value: 'DISABLED' }
        ]
      }
    ],
    expect: [
      { status: [200, 204], notes: 'Status updated' }
    ],
    source: 'auth-autoconfigure/.../PolicyAdminController.java'
  },
  {
    id: 'D8',
    area: 'admin',
    title: 'List Email Templates',
    description: 'Queries available transactional email templates (sign-up verification, password recovery, login alerts).',
    guide: 'docs/guide/04-authentication.md',
    method: 'GET',
    path: '/v1/auth/admin/email-templates',
    auth: 'admin',
    needs: ['mail'],
    expect: [
      { status: [200], notes: 'Array of registered email templates' }
    ],
    source: 'auth-mailer'
  }
];
