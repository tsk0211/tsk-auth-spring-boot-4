export type FeatureArea =
  | 'public'
  | 'auth'
  | 'account'
  | 'factors'
  | 'sessions'
  | 'recovery'
  | 'verification'
  | 'admin'
  | 'authz'
  | 'machine'
  | 'business';

export interface Field {
  name: string;
  label: string;
  type: 'string' | 'number' | 'boolean' | 'password' | 'select' | 'json';
  required?: boolean;
  defaultValue?: any;
  options?: { label: string; value: any }[];
  placeholder?: string;
  description?: string;
}

export interface Feature {
  id: string; // e.g. 'auth.start-login', 'P1', etc.
  area: FeatureArea;
  title: string;
  description: string;
  guide: string; // e.g. 'docs/guide/04-authentication.md'
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  path: string;
  auth: 'none' | 'bearer' | 'refresh-cookie' | 'admin';
  needs?: string[]; // e.g. ['mfa.totp'], ['mail'], ['admin']
  pathParams?: Field[];
  query?: Field[];
  headers?: Field[];
  body?: Field[];
  fillFrom?: Record<string, string>; // e.g. { id: 'session.userId', sessionId: 'session.id' }
  expect: { status: number[]; notes?: string }[];
  gotchas?: string[];
  source?: string;
}
