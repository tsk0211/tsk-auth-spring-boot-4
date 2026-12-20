import { Feature } from '../feature.types';

export const PUBLIC_FEATURES: Feature[] = [
  {
    id: 'P1',
    area: 'public',
    title: 'Provider Capabilities Discovery',
    description: 'Queries which login methods, multi-factor authentication providers, and third-party social IDPs are enabled in the running system.',
    guide: 'docs/guide/04-authentication.md',
    method: 'GET',
    path: '/v1/auth/providers',
    auth: 'none',
    expect: [
      { status: [200], notes: 'Returns JSON object of enabled identity providers and MFA factors' }
    ],
    source: 'auth-autoconfigure/.../ProviderController.java'
  },
  {
    id: 'P2',
    area: 'public',
    title: 'Check Username Availability',
    description: 'Checks whether a given username is available or already taken. Debounced and subject to client rate-limiting.',
    guide: 'docs/guide/04-authentication.md',
    method: 'GET',
    path: '/v1/auth/usernames/{username}',
    auth: 'none',
    pathParams: [
      {
        name: 'username',
        label: 'Username',
        type: 'string',
        required: true,
        placeholder: 'e.g. alice, bob_123',
        description: 'Desired username to check'
      }
    ],
    expect: [
      { status: [200], notes: 'Username is available ({available: true})' },
      { status: [409], notes: 'Username is already taken ({available: false})' },
      { status: [429], notes: 'Rate limited after too many checks' }
    ],
    source: 'auth-autoconfigure/.../AccountController.java'
  },
  {
    id: 'P3',
    area: 'public',
    title: 'JWKS Public Signing Keys',
    description: 'Exposes RFC 7517 JSON Web Key Set containing public keys used by gateways and microservices to verify JWT access tokens.',
    guide: 'docs/guide/06-gateway.md',
    method: 'GET',
    path: '/.well-known/jwks.json',
    auth: 'none',
    expect: [
      { status: [200], notes: 'JWKS JSON containing keys array with kid, kty, alg, and n/e public components' }
    ],
    source: 'auth-autoconfigure/.../JwksController.java'
  }
];
