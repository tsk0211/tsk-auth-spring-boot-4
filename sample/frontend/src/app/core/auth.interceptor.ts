import { HttpInterceptorFn, HttpRequest, HttpHandlerFn, HttpEvent, HttpResponse, HttpErrorResponse, HttpHeaders } from '@angular/common/http';
import { inject } from '@angular/core';
import { Observable, throwError, of, Subject } from 'rxjs';
import { catchError, finalize, map, switchMap, tap } from 'rxjs/operators';
import { AuthStore } from './auth.store';
import { InspectorService } from './inspector.service';
import { NotifyService } from './notify.service';
import { getCookie } from './csrf.util';

// Shared single-flight refresh state
let refreshSubject: Subject<string | null> | null = null;

export const authInterceptor: HttpInterceptorFn = (req: HttpRequest<unknown>, next: HttpHandlerFn): Observable<HttpEvent<unknown>> => {
  const authStore = inject(AuthStore);
  const token = authStore.accessToken();

  // If token is available and request has no auth header yet, attach Bearer token
  if (token && !req.headers.has('Authorization')) {
    const cloned = req.clone({
      setHeaders: {
        Authorization: `Bearer ${token}`
      }
    });
    return next(cloned);
  }

  return next(req);
};

export const inspectorInterceptor: HttpInterceptorFn = (req: HttpRequest<unknown>, next: HttpHandlerFn): Observable<HttpEvent<unknown>> => {
  const inspector = inject(InspectorService);
  const startTime = Date.now();

  const reqHeaders: Record<string, string> = {};
  req.headers.keys().forEach(k => {
    reqHeaders[k] = req.headers.get(k) || '';
  });

  const hasCsrfHeader = req.headers.has('X-XSRF-TOKEN');
  // Check if cookies are accessible (e.g. document.cookie has _sid or XSRF-TOKEN)
  const hasRefreshCookie = typeof document !== 'undefined' && document.cookie.includes('_sid');

  return next(req).pipe(
    tap({
      next: (event: HttpEvent<unknown>) => {
        if (event instanceof HttpResponse) {
          const duration = Date.now() - startTime;
          const respHeaders: Record<string, string> = {};
          event.headers.keys().forEach(k => {
            respHeaders[k] = event.headers.get(k) || '';
          });

          inspector.addEntry({
            timestamp: new Date(startTime),
            method: req.method,
            url: req.urlWithParams || req.url,
            status: event.status,
            durationMs: duration,
            requestHeaders: reqHeaders,
            requestBody: req.body,
            responseHeaders: respHeaders,
            responseBody: event.body,
            hasCsrfHeader,
            hasRefreshCookie,
            isError: false
          });
        }
      },
      error: (error: HttpErrorResponse) => {
        const duration = Date.now() - startTime;
        const respHeaders: Record<string, string> = {};
        if (error.headers) {
          error.headers.keys().forEach(k => {
            respHeaders[k] = error.headers.get(k) || '';
          });
        }

        inspector.addEntry({
          timestamp: new Date(startTime),
          method: req.method,
          url: req.urlWithParams || req.url,
          status: error.status,
          durationMs: duration,
          requestHeaders: reqHeaders,
          requestBody: req.body,
          responseHeaders: respHeaders,
          responseBody: error.error,
          hasCsrfHeader,
          hasRefreshCookie,
          isError: true
        });
      }
    })
  );
};

export const autoRefreshInterceptor: HttpInterceptorFn = (req: HttpRequest<unknown>, next: HttpHandlerFn): Observable<HttpEvent<unknown>> => {
  const authStore = inject(AuthStore);
  const notify = inject(NotifyService);

  return next(req).pipe(
    catchError((error: HttpErrorResponse) => {
      // Never retry auth/session/login endpoints to prevent infinite loops
      const isAuthEndpoint =
        req.url.includes('/v1/auth/sessions') ||
        req.url.includes('/v1/auth/accounts') ||
        req.url.includes('/oauth/');

      const alreadyRetried = req.headers.has('X-Retry-Attempt');

      if (error.status === 401 && !isAuthEndpoint && !alreadyRetried && authStore.autoRefresh()) {
        const sessionId = authStore.sessionId() || getCookie('_sid');

        if (!sessionId) {
          authStore.clearSession();
          return throwError(() => error);
        }

        // Single-flight refresh coordination using Subject
        if (!refreshSubject) {
          refreshSubject = new Subject<string | null>();
          const currentSubject = refreshSubject;

          const xsrfToken = getCookie('XSRF-TOKEN');
          const refreshHeaders: Record<string, string> = {
            'X-Retry-Attempt': '1'
          };
          if (xsrfToken) {
            refreshHeaders['X-XSRF-TOKEN'] = xsrfToken;
          }

          const refreshReq = new HttpRequest<any>(
            'POST',
            `/v1/auth/sessions/${sessionId}/tokens`,
            {},
            {
              headers: new HttpHeaders(refreshHeaders),
              withCredentials: true
            }
          );

          next(refreshReq).subscribe({
            next: (event: HttpEvent<any>) => {
              if (event instanceof HttpResponse) {
                const newAccessToken = event.body?.accessToken;
                if (newAccessToken) {
                  authStore.updateToken(newAccessToken);
                  notify.toast('info', 'Session token automatically refreshed');
                  currentSubject.next(newAccessToken);
                  currentSubject.complete();
                } else {
                  currentSubject.next(null);
                  currentSubject.complete();
                }
                refreshSubject = null;
              }
            },
            error: (refreshErr) => {
              authStore.clearSession();
              notify.toast('error', 'Session expired. Please sign in again.');
              currentSubject.error(refreshErr);
              refreshSubject = null;
            }
          });
        }

        return refreshSubject.pipe(
          switchMap((newToken) => {
            if (!newToken) {
              return throwError(() => error);
            }
            const retryReq = req.clone({
              setHeaders: {
                Authorization: `Bearer ${newToken}`,
                'X-Retry-Attempt': '1'
              }
            });
            return next(retryReq);
          })
        );
      }

      return throwError(() => error);
    })
  );
};
