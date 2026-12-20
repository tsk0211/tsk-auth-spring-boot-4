import { ALL_FEATURES, getFeatureById } from './catalog.data';

describe('Feature Catalog Contract', () => {
  const REQUIRED_IDS = [
    // Section 6.1 Public
    'P1', 'P2', 'P3',
    // Section 6.2 Auth & Sessions
    'A1', 'A2-start', 'A2-factor', 'A2-challenge', 'A2-poll', 'A4', 'A5-list', 'A5-delete-one', 'A5-delete-all', 'A5-delete-others', 'A7',
    // Section 6.3 Account Center
    'C1', 'C2', 'C3-password', 'C3-pin', 'C3-credentials-list', 'C3-credentials-add', 'C4', 'C5',
    // Section 6.4 Factors
    'M1', 'M2-start', 'M2-confirm', 'M3', 'M4', 'M5', 'M6', 'M6-challenge', 'M7-list', 'M7-regen',
    // Section 6.5 Recovery & Verification
    'R1-request', 'R1-confirm', 'R2-request', 'R2-confirm',
    // Section 6.6 Admin Console
    'D1', 'D2', 'D3-list', 'D3-status', 'D3-delete', 'D4-grant', 'D4-revoke', 'D5-rotate', 'D6', 'D7-list', 'D7-create', 'D7-validate', 'D7-simulate', 'D7-status', 'D8'
  ];

  it('should contain all required endpoint IDs from Section 6', () => {
    for (const id of REQUIRED_IDS) {
      const feat = getFeatureById(id);
      expect(feat).withContext(`Feature ID '${id}' must exist in catalog`).toBeDefined();
    }
  });

  it('no feature should be missing description or guide reference', () => {
    for (const feat of ALL_FEATURES) {
      expect(feat.description).withContext(`Feature '${feat.id}' must have description`).toBeTruthy();
      expect(feat.guide).withContext(`Feature '${feat.id}' must have guide path`).toBeTruthy();
      expect(feat.title).withContext(`Feature '${feat.id}' must have title`).toBeTruthy();
      expect(feat.method).withContext(`Feature '${feat.id}' must have valid HTTP method`).toBeTruthy();
    }
  });

  it('every path parameter placeholder in URL should have matching field definition in pathParams', () => {
    const placeholderRegex = /\{([a-zA-Z0-9_-]+)\}/g;

    for (const feat of ALL_FEATURES) {
      let match;
      const expectedParams: string[] = [];
      while ((match = placeholderRegex.exec(feat.path)) !== null) {
        expectedParams.push(match[1]);
      }

      if (expectedParams.length > 0) {
        expect(feat.pathParams)
          .withContext(`Feature '${feat.id}' has path placeholders [${expectedParams.join(', ')}] but missing pathParams`)
          .toBeDefined();

        for (const param of expectedParams) {
          const found = feat.pathParams?.some(p => p.name === param);
          expect(found)
            .withContext(`Feature '${feat.id}' path parameter '{${param}}' must be defined in pathParams`)
            .toBeTrue();
        }
      }
    }
  });
});
