import { TestBed } from '@angular/core/testing';
import { InspectorService } from './inspector.service';

describe('InspectorService', () => {
  let service: InspectorService;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [InspectorService]
    });
    service = TestBed.inject(InspectorService);
  });

  it('should be created and default to globalMaskSecrets=true', () => {
    expect(service).toBeTruthy();
    expect(service.globalMaskSecrets()).toBeTrue();
    expect(service.entries().length).toBe(0);
  });

  it('should mask sensitive keys in objects by default', () => {
    const rawData = {
      email: 'user@example.com',
      password: 'superSecretPassword',
      value: 'totp-proof-code-123456',
      nested: {
        accessToken: 'jwt-token-string',
        refreshToken: 'refresh-cookie-value',
        normalField: 'hello'
      }
    };

    const masked = service.maskData(rawData, true);
    expect(masked.email).toBe('user@example.com');
    expect(masked.password).toBe('[MASKED]');
    expect(masked.value).toBe('[MASKED]');
    expect(masked.nested.accessToken).toBe('[MASKED]');
    expect(masked.nested.refreshToken).toBe('[MASKED]');
    expect(masked.nested.normalField).toBe('hello');
  });

  it('should unmask data when shouldMask is false', () => {
    const rawData = {
      password: 'mypassword',
      token: 'mytoken'
    };
    const unmasked = service.maskData(rawData, false);
    expect(unmasked.password).toBe('mypassword');
    expect(unmasked.token).toBe('mytoken');
  });

  it('should mask Authorization header by default', () => {
    const headers = {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer secret-jwt-token-xyz'
    };
    const masked = service.maskHeaders(headers, true);
    expect(masked['Content-Type']).toBe('application/json');
    expect(masked['Authorization']).toBe('Bearer [MASKED]');
  });

  it('should cap history at 200 entries', () => {
    for (let i = 0; i < 210; i++) {
      service.addEntry({
        timestamp: new Date(),
        method: 'GET',
        url: `/test/${i}`,
        status: 200,
        durationMs: 10,
        requestHeaders: {},
        requestBody: null,
        responseHeaders: {},
        responseBody: null,
        hasCsrfHeader: false,
        hasRefreshCookie: false,
        isError: false
      });
    }
    expect(service.entries().length).toBe(200);
    // Newest is first
    expect(service.entries()[0].url).toBe('/test/209');
  });
});
