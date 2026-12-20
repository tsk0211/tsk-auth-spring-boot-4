import { Injectable, inject } from '@angular/core';
import { HttpClient, HttpHeaders, HttpParams, HttpResponse } from '@angular/common/http';
import { firstValueFrom } from 'rxjs';
import { environment } from '../../environments/environment';

export interface RequestOptions {
  headers?: Record<string, string>;
  params?: Record<string, any>;
  body?: any;
  withCredentials?: boolean;
}

export interface ApiResponse<T = any> {
  status: number;
  body: T;
}

@Injectable({
  providedIn: 'root'
})
export class ApiService {
  private http = inject(HttpClient);
  private readonly baseUrl = environment.apiBase || '';

  async get<T = any>(endpoint: string, options?: RequestOptions): Promise<ApiResponse<T>> {
    const res = await firstValueFrom(
      this.http.get<T>(this.resolveUrl(endpoint), {
        headers: this.buildHeaders(options?.headers),
        params: this.buildParams(options?.params),
        withCredentials: options?.withCredentials ?? true,
        observe: 'response',
      })
    );
    return { status: res.status, body: res.body as T };
  }

  async post<T = any>(endpoint: string, body?: any, options?: RequestOptions): Promise<ApiResponse<T>> {
    const res = await firstValueFrom(
      this.http.post<T>(this.resolveUrl(endpoint), body ?? options?.body ?? {}, {
        headers: this.buildHeaders(options?.headers),
        params: this.buildParams(options?.params),
        withCredentials: options?.withCredentials ?? true,
        observe: 'response',
      })
    );
    return { status: res.status, body: res.body as T };
  }

  async put<T = any>(endpoint: string, body?: any, options?: RequestOptions): Promise<ApiResponse<T>> {
    const res = await firstValueFrom(
      this.http.put<T>(this.resolveUrl(endpoint), body ?? options?.body ?? {}, {
        headers: this.buildHeaders(options?.headers),
        params: this.buildParams(options?.params),
        withCredentials: options?.withCredentials ?? true,
        observe: 'response',
      })
    );
    return { status: res.status, body: res.body as T };
  }

  async patch<T = any>(endpoint: string, body?: any, options?: RequestOptions): Promise<ApiResponse<T>> {
    const res = await firstValueFrom(
      this.http.patch<T>(this.resolveUrl(endpoint), body ?? options?.body ?? {}, {
        headers: this.buildHeaders(options?.headers),
        params: this.buildParams(options?.params),
        withCredentials: options?.withCredentials ?? true,
        observe: 'response',
      })
    );
    return { status: res.status, body: res.body as T };
  }

  async delete<T = any>(endpoint: string, options?: RequestOptions): Promise<ApiResponse<T>> {
    const res = await firstValueFrom(
      this.http.delete<T>(this.resolveUrl(endpoint), {
        headers: this.buildHeaders(options?.headers),
        params: this.buildParams(options?.params),
        body: options?.body,
        withCredentials: options?.withCredentials ?? true,
        observe: 'response',
      })
    );
    return { status: res.status, body: res.body as T };
  }

  resolveUrl(endpoint: string): string {
    if (endpoint.startsWith('http://') || endpoint.startsWith('https://')) {
      return endpoint;
    }
    const cleanEndpoint = endpoint.startsWith('/') ? endpoint : `/${endpoint}`;
    return `${this.baseUrl}${cleanEndpoint}`;
  }

  generateCurl(method: string, endpoint: string, headers?: Record<string, string>, body?: any): string {
    const fullUrl = this.resolveUrl(endpoint);
    let curl = `curl -X ${method.toUpperCase()} "${fullUrl}"`;

    if (headers) {
      for (const [k, v] of Object.entries(headers)) {
        curl += ` \\\n  -H "${k}: ${v}"`;
      }
    }

    if (body !== undefined && body !== null && method.toUpperCase() !== 'GET') {
      const jsonBody = typeof body === 'string' ? body : JSON.stringify(body, null, 2);
      const escaped = jsonBody.replace(/'/g, `'\\''`);
      curl += ` \\\n  -d '${escaped}'`;
    }

    return curl;
  }

  private buildHeaders(headers?: Record<string, string>): HttpHeaders {
    let httpHeaders = new HttpHeaders();
    if (headers) {
      for (const [k, v] of Object.entries(headers)) {
        httpHeaders = httpHeaders.set(k, v);
      }
    }
    return httpHeaders;
  }

  private buildParams(params?: Record<string, any>): HttpParams {
    let httpParams = new HttpParams();
    if (params) {
      for (const [k, v] of Object.entries(params)) {
        if (v !== undefined && v !== null && v !== '') {
          httpParams = httpParams.set(k, String(v));
        }
      }
    }
    return httpParams;
  }
}
