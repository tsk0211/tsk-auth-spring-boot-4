import { TestBed } from '@angular/core/testing';
import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { authInterceptor, autoRefreshInterceptor } from './auth.interceptor';
import { AuthStore } from './auth.store';
import { NotifyService } from './notify.service';

describe('AutoRefreshInterceptor', () => {
  let http: HttpClient;
  let httpMock: HttpTestingController;
  let authStore: AuthStore;
  let notifyService: jasmine.SpyObj<NotifyService>;

  beforeEach(() => {
    const notifySpy = jasmine.createSpyObj('NotifyService', ['toast']);

    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(withInterceptors([authInterceptor, autoRefreshInterceptor])),
        provideHttpClientTesting(),
        AuthStore,
        { provide: NotifyService, useValue: notifySpy }
      ]
    });

    http = TestBed.inject(HttpClient);
    httpMock = TestBed.inject(HttpTestingController);
    authStore = TestBed.inject(AuthStore);
    notifyService = TestBed.inject(NotifyService) as jasmine.SpyObj<NotifyService>;
  });

  afterEach(() => {
    httpMock.verify();
  });

  it('should attach Bearer token if accessToken is present in AuthStore', () => {
    authStore.setSession({ accessToken: 'valid-test-token' });

    http.get('/api/protected').subscribe();

    const req = httpMock.expectOne('/api/protected');
    expect(req.request.headers.get('Authorization')).toBe('Bearer valid-test-token');
    req.flush({ data: 'ok' });
  });

  it('should perform single-flight refresh and retry request once on 401', () => {
    authStore.setSession({
      accessToken: 'expired-token',
      sessionId: 'sess-123'
    });
    expect(authStore.autoRefresh()).toBeTrue();

    // Trigger two concurrent requests that both fail with 401
    let resp1: any = null;
    let resp2: any = null;

    http.get('/api/resource1').subscribe(r => (resp1 = r));
    http.get('/api/resource2').subscribe(r => (resp2 = r));

    // Both initial requests receive 401 Unauthorized
    const req1 = httpMock.expectOne('/api/resource1');
    const req2 = httpMock.expectOne('/api/resource2');

    req1.flush('Unauthorized', { status: 401, statusText: 'Unauthorized' });
    req2.flush('Unauthorized', { status: 401, statusText: 'Unauthorized' });

    // Expect exactly ONE refresh request (single-flight)
    const refreshReq = httpMock.expectOne('/v1/auth/sessions/sess-123/tokens');
    expect(refreshReq.request.method).toBe('POST');

    // Simulate successful refresh returning new token
    refreshReq.flush({
      accessToken: 'refreshed-new-token',
      sessionId: 'sess-123'
    });

    // Expect both requests to be retried with the new token
    const retry1 = httpMock.expectOne('/api/resource1');
    const retry2 = httpMock.expectOne('/api/resource2');

    expect(retry1.request.headers.get('Authorization')).toBe('Bearer refreshed-new-token');
    expect(retry2.request.headers.get('Authorization')).toBe('Bearer refreshed-new-token');

    retry1.flush({ result: 'success-1' });
    retry2.flush({ result: 'success-2' });

    expect(resp1).toEqual({ result: 'success-1' });
    expect(resp2).toEqual({ result: 'success-2' });
    expect(authStore.accessToken()).toBe('refreshed-new-token');
  });

  it('should not retry if autoRefresh is disabled', () => {
    authStore.setSession({
      accessToken: 'expired-token',
      sessionId: 'sess-123'
    });
    authStore.toggleAutoRefresh(); // Turn off
    expect(authStore.autoRefresh()).toBeFalse();

    let errorThrown = false;
    http.get('/api/resource').subscribe({
      error: () => (errorThrown = true)
    });

    const req = httpMock.expectOne('/api/resource');
    req.flush('Unauthorized', { status: 401, statusText: 'Unauthorized' });

    // No refresh request should be made
    httpMock.expectNone('/v1/auth/sessions/sess-123/tokens');
    expect(errorThrown).toBeTrue();
  });
});
