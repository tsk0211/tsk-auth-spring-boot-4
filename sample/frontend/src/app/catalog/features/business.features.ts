import { Feature } from '../feature.types';

const idParam = {
  name: 'id',
  label: 'Agent id',
  type: 'string' as const,
  required: true,
  placeholder: 'the id returned when the agent was created'
};

export const BUSINESS_FEATURES: Feature[] = [
  {
    id: 'B1-whoami',
    area: 'business',
    title: 'Downstream Gateway Identity (whoami)',
    description: 'Calls the agent service behind the gateway and shows the identity it received. The gateway validated the token, removed any X-User-Id you tried to send, and injected the real one.',
    guide: 'docs/guide/06-gateway.md',
    method: 'GET',
    path: '/api/whoami',
    auth: 'bearer',
    expect: [
      { status: [200], notes: 'Returns the caller id and global roles as the downstream service received them' },
      { status: [401], notes: 'The gateway rejected a missing or invalid token' }
    ],
    gotchas: ['The downstream service trusts these headers, so it must only be reachable through the gateway'],
    source: 'sample/agent-service/.../PlatformController.java'
  },
  {
    id: 'B2-list',
    area: 'business',
    title: 'List my agents',
    description: 'Lists the agents the caller owns or that were shared with them. A list cannot be guarded by one annotation, so the service filters it with the policy engine. A platform owner or admin sees every agent.',
    guide: 'docs/guide/05-authorization.md',
    method: 'GET',
    path: '/api/agents',
    auth: 'bearer',
    expect: [{ status: [200], notes: 'Only what the caller may read' }, { status: [401] }],
    source: 'sample/agent-service/.../AgentService.java (listVisibleTo)'
  },
  {
    id: 'B3-create',
    area: 'business',
    title: 'Create an agent (and become its owner)',
    description: 'Needs the global permission agent:create, which every account has through the USER role. The library does not create an owner for you: the service grants the creator the AGENT_OWNER role in the same transaction.',
    guide: 'docs/guide/05-authorization.md',
    method: 'POST',
    path: '/api/agents',
    auth: 'bearer',
    body: [
      { name: 'name', label: 'Name', type: 'string', required: true, placeholder: '3 to 80 characters' },
      { name: 'prompt', label: 'Prompt', type: 'string', placeholder: 'optional, up to 4000 characters' }
    ],
    expect: [
      { status: [201], notes: 'The new agent, including its id' },
      { status: [400], notes: 'Validation errors by field' },
      { status: [403], notes: 'agent:create was denied (for example an explicit deny on the global scope)' }
    ],
    source: 'sample/agent-service/.../AgentController.java'
  },
  {
    id: 'B4-get',
    area: 'business',
    title: 'Read an agent',
    description: '@Authorize(value = "agent:read", resourceParam = "id"): the engine checks the permission on this one agent.',
    guide: 'docs/guide/05-authorization.md',
    method: 'GET',
    path: '/api/agents/{id}',
    auth: 'bearer',
    pathParams: [idParam],
    expect: [
      { status: [200] },
      { status: [403], notes: 'No relationship, or the role lacks agent:read. The body has a requestId; the real reason is in the service log under it' },
      { status: [404], notes: 'Only seen by someone who may read all agents' }
    ],
    source: 'sample/agent-service/.../AgentController.java'
  },
  {
    id: 'B5-update',
    area: 'business',
    title: 'Update an agent',
    description: 'Needs agent:update on the agent. Owners and editors have it; viewers do not.',
    guide: 'docs/guide/05-authorization.md',
    method: 'PUT',
    path: '/api/agents/{id}',
    auth: 'bearer',
    pathParams: [idParam],
    body: [
      { name: 'name', label: 'New name', type: 'string', placeholder: '3 to 80 characters' },
      { name: 'prompt', label: 'New prompt', type: 'string' }
    ],
    expect: [{ status: [200] }, { status: [400] }, { status: [403] }],
    source: 'sample/agent-service/.../AgentController.java'
  },
  {
    id: 'B6-delete',
    area: 'business',
    title: 'Delete an agent',
    description: 'Needs agent:delete (owner only). The service also revokes every relationship on the agent so no grant outlives the data.',
    guide: 'docs/guide/05-authorization.md',
    method: 'DELETE',
    path: '/api/agents/{id}',
    auth: 'bearer',
    pathParams: [idParam],
    expect: [{ status: [204] }, { status: [403] }],
    source: 'sample/agent-service/.../AgentService.java (delete)'
  },
  {
    id: 'B7-share',
    area: 'business',
    title: 'Share an agent with another user',
    description: 'Gives a user a role on this agent. Only the owner role holds agent:share, so a viewer or editor cannot pass it on. Sharing again with another role replaces the first grant. Use /api/whoami as the other user to get their id.',
    guide: 'docs/guide/05-authorization.md',
    method: 'POST',
    path: '/api/agents/{id}/share',
    auth: 'bearer',
    pathParams: [idParam],
    body: [
      { name: 'userId', label: 'User id to share with', type: 'string', required: true },
      {
        name: 'role',
        label: 'Role',
        type: 'select',
        defaultValue: 'AGENT_VIEWER',
        options: [
          { label: 'Viewer (read)', value: 'AGENT_VIEWER' },
          { label: 'Editor (read, update)', value: 'AGENT_EDITOR' }
        ]
      }
    ],
    expect: [{ status: [200], notes: 'changed:false means they already had that role' }, { status: [400] }, { status: [403] }],
    source: 'sample/agent-service/.../AgentService.java (share)'
  },
  {
    id: 'B8-unshare',
    area: 'business',
    title: 'Remove a user\'s access to an agent',
    description: 'Revokes every grant the user holds on this agent. The owner cannot be removed.',
    guide: 'docs/guide/05-authorization.md',
    method: 'POST',
    path: '/api/agents/{id}/unshare',
    auth: 'bearer',
    pathParams: [idParam],
    body: [{ name: 'userId', label: 'User id', type: 'string', required: true }],
    expect: [{ status: [200], notes: 'removed = number of grants revoked' }, { status: [400] }, { status: [403] }],
    source: 'sample/agent-service/.../AgentService.java (unshare)'
  },
  {
    id: 'B9-access',
    area: 'business',
    title: 'Who has access to an agent',
    description: 'Lists the holders of each role on the agent. Needs agent:share, so only the owner sees it.',
    guide: 'docs/guide/05-authorization.md',
    method: 'GET',
    path: '/api/agents/{id}/access',
    auth: 'bearer',
    pathParams: [idParam],
    expect: [{ status: [200] }, { status: [403] }],
    source: 'sample/agent-service/.../AgentService.java (access)'
  },
  {
    id: 'B10-summary',
    area: 'business',
    title: 'Admin summary (global permission)',
    description: '@Authorize("system:config") with no resource: a global check. Only roles that hold system:config (the platform owner and admins) pass.',
    guide: 'docs/guide/05-authorization.md',
    method: 'GET',
    path: '/api/admin/summary',
    auth: 'admin',
    needs: ['admin'],
    expect: [{ status: [200] }, { status: [403], notes: 'Any normal user' }],
    source: 'sample/agent-service/.../PlatformController.java'
  },
  {
    id: 'B11-ping',
    area: 'business',
    title: 'Public route (no token)',
    description: 'A route the gateway and the service both leave open. Specific public routes must be listed before the protected ones in the gateway.',
    guide: 'docs/guide/06-gateway.md',
    method: 'GET',
    path: '/api/public/ping',
    auth: 'none',
    expect: [{ status: [200] }],
    source: 'sample/gateway/.../application.yml'
  },
  {
    id: 'B12-outbox',
    area: 'business',
    title: 'Dev outbox: SMS codes and emails (sample only)',
    description: 'The sample replaces the SMS and email transports with ones that store the message here, so you can read one-time codes and links without a provider. Never enable this outside a demo.',
    guide: 'docs/guide/04-authentication.md',
    method: 'GET',
    path: '/dev/outbox',
    auth: 'none',
    expect: [{ status: [200], notes: 'Newest first: kind, to, subject, text' }, { status: [404], notes: 'The outbox is switched off' }],
    gotchas: ['Open to anyone on purpose. This is the opposite of what a real deployment should do'],
    source: 'sample/backend/.../dev/DevOutboxController.java'
  }
];
