import { TestBed } from '@angular/core/testing';
import { HttpClient, provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { CapabilityService } from './capability.service';
import { AuthStore } from './auth.store';

describe('CapabilityService', () => {
  let service: CapabilityService;
  let httpMock: HttpTestingController;
  let authStore: AuthStore;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        CapabilityService,
        AuthStore
      ]
    });

    service = TestBed.inject(CapabilityService);
    httpMock = TestBed.inject(HttpTestingController);
    authStore = TestBed.inject(AuthStore);
  });

  afterEach(() => {
    httpMock.verify();
  });

  it('should be created and default capabilities available', () => {
    expect(service).toBeTruthy();
    expect(service.isCapabilityEnabled('mfa.totp')).toBeTrue();
  });

  it('should probe live system and update capabilities', async () => {
    const probePromise = service.probeSystem();

    const provReq = httpMock.expectOne('/v1/auth/providers');
    expect(provReq.request.method).toBe('GET');
    provReq.flush({
      totp: { enabled: true },
      sms: { enabled: true },
      webauthn: { enabled: false },
      google: true
    });

    const resReq = httpMock.expectOne('/v1/auth/authorization/resources');
    expect(resReq.request.method).toBe('GET');
    resReq.flush(['order', 'product']);

    await probePromise;

    expect(service.isCapabilityEnabled('mfa.sms')).toBeTrue();
    expect(service.isCapabilityEnabled('oauth.google')).toBeTrue();
    expect(service.resourceTypes()).toEqual(['order', 'product']);
  });

  it('should return gating explanation for disabled capabilities', () => {
    const info = service.getGatingInfo('mfa.webauthn');
    expect(info.property).toBe('tsk.auth.providers.mfa.webauthn.enabled');
    expect(info.hint).toContain('WebAuthn');
  });
});
