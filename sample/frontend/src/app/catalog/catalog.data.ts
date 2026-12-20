import { Feature } from './feature.types';
import { PUBLIC_FEATURES } from './features/public.features';
import { AUTH_FEATURES } from './features/auth.features';
import { ACCOUNT_FEATURES } from './features/account.features';
import { FACTORS_FEATURES } from './features/factors.features';
import { RECOVERY_FEATURES } from './features/recovery.features';
import { ADMIN_FEATURES } from './features/admin.features';
import { BUSINESS_FEATURES } from './features/business.features';

export const ALL_FEATURES: Feature[] = [
  ...PUBLIC_FEATURES,
  ...AUTH_FEATURES,
  ...ACCOUNT_FEATURES,
  ...FACTORS_FEATURES,
  ...RECOVERY_FEATURES,
  ...ADMIN_FEATURES,
  ...BUSINESS_FEATURES
];

export function getFeatureById(id: string): Feature | undefined {
  return ALL_FEATURES.find(f => f.id === id);
}

export function getFeaturesByArea(area: string): Feature[] {
  return ALL_FEATURES.filter(f => f.area === area);
}
