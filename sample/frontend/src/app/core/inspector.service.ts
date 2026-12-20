import { Injectable, signal, computed } from '@angular/core';

export interface InspectorEntry {
  id: string;
  timestamp: Date;
  method: string;
  url: string;
  status: number;
  durationMs: number;
  requestHeaders: Record<string, string>;
  requestBody: any;
  responseHeaders: Record<string, string>;
  responseBody: any;
  hasCsrfHeader: boolean;
  hasRefreshCookie: boolean;
  isError: boolean;
  revealed?: boolean;
}

@Injectable({
  providedIn: 'root'
})
export class InspectorService {
  private readonly MAX_ENTRIES = 200;
  private readonly _entries = signal<InspectorEntry[]>([]);
  readonly globalMaskSecrets = signal<boolean>(true);
  readonly isOpen = signal<boolean>(false);

  readonly entries = this._entries.asReadonly();

  readonly errorCount = computed(() => {
    return this._entries().filter(e => e.isError).length;
  });

  addEntry(entry: Omit<InspectorEntry, 'id' | 'revealed'>): void {
    const newEntry: InspectorEntry = {
      ...entry,
      id: 'req-' + Math.random().toString(36).substring(2, 9),
      revealed: false
    };

    this._entries.update(list => [newEntry, ...list].slice(0, this.MAX_ENTRIES));
  }

  clear(): void {
    this._entries.set([]);
  }

  toggleOpen(): void {
    this.isOpen.update(val => !val);
  }

  toggleReveal(id: string): void {
    this._entries.update(list =>
      list.map(entry => (entry.id === id ? { ...entry, revealed: !entry.revealed } : entry))
    );
  }

  toggleGlobalMask(): void {
    this.globalMaskSecrets.update(v => !v);
  }

  /**
   * Sanitizes payload data according to masking rules.
   */
  maskData(data: any, shouldMask: boolean): any {
    if (!shouldMask || data === null || data === undefined) {
      return data;
    }

    if (typeof data === 'string') {
      // Check if it's JSON string
      try {
        const parsed = JSON.parse(data);
        return JSON.stringify(this.maskObject(parsed, true), null, 2);
      } catch {
        return data;
      }
    }

    if (typeof data === 'object') {
      return this.maskObject(data, true);
    }

    return data;
  }

  private maskObject(obj: any, mask: boolean): any {
    if (!mask || obj === null || typeof obj !== 'object') {
      return obj;
    }

    if (Array.isArray(obj)) {
      return obj.map(item => this.maskObject(item, mask));
    }

    const masked: Record<string, any> = {};
    const sensitiveKeys = [
      'password',
      'value',
      'accesstoken',
      'refreshtoken',
      'token',
      'secret',
      'proof',
      'code',
      'pin',
      'currentpassword',
      'newpassword',
      'clientsecret'
    ];

    for (const [key, val] of Object.entries(obj)) {
      const lowerKey = key.toLowerCase();
      const isSensitive = sensitiveKeys.some(sk => lowerKey.includes(sk));

      if (isSensitive) {
        masked[key] = '[MASKED]';
      } else if (val !== null && typeof val === 'object') {
        masked[key] = this.maskObject(val, mask);
      } else {
        masked[key] = val;
      }
    }
    return masked;
  }

  maskHeaders(headers: Record<string, string>, shouldMask: boolean): Record<string, string> {
    if (!shouldMask) return headers;
    const res: Record<string, string> = {};
    for (const [key, val] of Object.entries(headers)) {
      const lower = key.toLowerCase();
      if (lower === 'authorization') {
        if (val.startsWith('Bearer ')) {
          res[key] = 'Bearer [MASKED]';
        } else {
          res[key] = '[MASKED]';
        }
      } else if (lower.includes('secret') || lower.includes('token') || lower.includes('key')) {
        res[key] = '[MASKED]';
      } else {
        res[key] = val;
      }
    }
    return res;
  }
}
