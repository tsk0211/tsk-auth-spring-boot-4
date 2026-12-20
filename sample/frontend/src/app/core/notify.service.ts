import { Injectable } from '@angular/core';
import Swal, { SweetAlertOptions, SweetAlertResult } from 'sweetalert2';

export interface ConfirmOptions {
  title: string;
  text: string;
  confirmText?: string;
  cancelText?: string;
  danger?: boolean;
}

export interface PromptOptions {
  title: string;
  label?: string;
  input?: 'text' | 'password' | 'email';
  inputValue?: string;
  placeholder?: string;
  validator?: (value: string) => string | null;
}

export interface CodePromptOptions {
  title: string;
  length?: number;
  text?: string;
}

export interface ShowQrOptions {
  dataUrl: string;
  secret: string;
  otpauth: string;
}

export interface ProgressOptions {
  title: string;
  steps?: string[] | string;
  current?: number;
  total?: number;
}

export interface InfoOptions {
  title: string;
  text?: string;
  html?: string;
}

@Injectable({
  providedIn: 'root'
})
export class NotifyService {
  private baseCustomClass(danger = false) {
    return {
      popup: 'swal-custom-popup',
      title: 'swal-custom-title',
      htmlContainer: 'swal-custom-html',
      confirmButton: danger ? 'swal-custom-confirm-danger' : 'swal-custom-confirm',
      cancelButton: 'swal-custom-cancel',
      input: 'swal-custom-input'
    };
  }

  toast(kindOrText: 'success' | 'error' | 'info' | 'warning' | string, textOrKind?: string): void {
    let icon: 'success' | 'error' | 'info' | 'warning' = 'info';
    let text = '';
    const knownKinds = ['success', 'error', 'info', 'warning'];

    if (knownKinds.includes(kindOrText)) {
      icon = kindOrText as any;
      text = textOrKind || '';
    } else {
      text = kindOrText;
      icon = (knownKinds.includes(textOrKind || '') ? textOrKind : 'info') as any;
    }

    Swal.fire({
      toast: true,
      position: 'top-end',
      icon: icon,
      text: text,
      showConfirmButton: false,
      timer: 3500,
      timerProgressBar: true,
      customClass: this.baseCustomClass()
    });
  }

  async confirm(optionsOrText: ConfirmOptions | string, text?: string): Promise<boolean> {
    const opts: ConfirmOptions = typeof optionsOrText === 'string'
      ? { title: 'Confirm', text: optionsOrText }
      : optionsOrText;
    const result: SweetAlertResult = await Swal.fire({
      title: opts.title,
      text: opts.text,
      icon: opts.danger ? 'warning' : 'question',
      showCancelButton: true,
      confirmButtonText: opts.confirmText || 'Confirm',
      cancelButtonText: opts.cancelText || 'Cancel',
      focusCancel: !!opts.danger,
      customClass: this.baseCustomClass(opts.danger)
    });
    return !!result.isConfirmed;
  }

  async prompt(optionsOrTitle: PromptOptions | string): Promise<string | null> {
    const opts: PromptOptions = typeof optionsOrTitle === 'string'
      ? { title: optionsOrTitle }
      : optionsOrTitle;
    const result: SweetAlertResult<string> = await Swal.fire({
      title: opts.title,
      text: opts.label,
      input: opts.input || 'text',
      inputValue: opts.inputValue || '',
      inputPlaceholder: opts.placeholder || '',
      showCancelButton: true,
      customClass: this.baseCustomClass(),
      inputValidator: (val: string) => {
        if (opts.validator) { return opts.validator(val); }
        if (!val || !val.trim()) { return 'This field is required'; }
        return null;
      }
    });
    if (result.isConfirmed && result.value !== undefined) { return result.value; }
    return null;
  }

  async codePrompt(optionsOrTitle: CodePromptOptions | string): Promise<string | null> {
    const opts: CodePromptOptions = typeof optionsOrTitle === 'string'
      ? { title: optionsOrTitle }
      : optionsOrTitle;
    const result: SweetAlertResult<string> = await Swal.fire({
      title: opts.title,
      text: opts.text || (opts.length ? `Enter the ${opts.length}-digit code` : 'Enter the code'),
      input: 'text',
      inputAttributes: {
        inputmode: 'numeric',
        pattern: '[0-9]*',
        autocomplete: 'one-time-code',
        maxlength: opts.length ? String(opts.length) : '20'
      },
      showCancelButton: true,
      confirmButtonText: 'Verify',
      customClass: this.baseCustomClass(),
      inputValidator: (val: string) => {
        if (!val || !val.trim()) { return 'Code cannot be empty'; }
        const cleaned = val.trim();
        if (opts.length && cleaned.length !== opts.length) { return `Code must be exactly ${opts.length} digits`; }
        return null;
      }
    });
    if (result.isConfirmed && result.value !== undefined) { return result.value.trim(); }
    return null;
  }

  async showQr(options: ShowQrOptions): Promise<void> {
    // Sanitize values to prevent HTML injection
    const escapedSecret = this.escapeHtml(options.secret);
    
    await Swal.fire({
      title: 'Scan QR Code',
      html: `
        <div style="text-align: center;">
          <div style="margin-bottom: 1rem;">
            <img src="${options.dataUrl}" alt="TOTP QR Code" style="max-width: 200px; border-radius: 8px; border: 1px solid var(--border-color, #cbd5e1);"/>
          </div>
          <p style="margin: 0.5rem 0; font-size: 0.875rem;">Can't scan? Use manual setup key:</p>
          <div style="display: flex; align-items: center; justify-content: center; gap: 0.5rem; margin-top: 0.25rem;">
            <code id="swal-secret-text" style="padding: 0.25rem 0.5rem; background: var(--code-bg, #f1f5f9); border: 1px solid var(--border-color, #cbd5e1); border-radius: 4px; font-weight: 600;">${escapedSecret}</code>
            <button id="swal-copy-secret-btn" type="button" style="padding: 0.25rem 0.5rem; font-size: 0.75rem; border: 1px solid var(--border-color, #cbd5e1); border-radius: 4px; background: var(--bg-surface, #fff); cursor: pointer;">Copy</button>
          </div>
        </div>
      `,
      confirmButtonText: 'Continue to verification',
      showCancelButton: true,
      customClass: this.baseCustomClass(),
      didOpen: () => {
        const copyBtn = document.getElementById('swal-copy-secret-btn');
        if (copyBtn) {
          copyBtn.onclick = () => {
            navigator.clipboard.writeText(options.secret);
            copyBtn.textContent = 'Copied!';
            setTimeout(() => {
              copyBtn.textContent = 'Copy';
            }, 2000);
          };
        }
      }
    });
  }

  async showCodes(codes: string[]): Promise<void> {
    const codeList = codes.map(c => `<div>${this.escapeHtml(c)}</div>`).join('');
    
    await Swal.fire({
      title: 'Backup Verification Codes',
      html: `
        <div style="text-align: left;">
          <p style="color: var(--danger, #dc2626); font-weight: 600; font-size: 0.875rem; margin-bottom: 0.5rem;">
            ⚠️ Save these codes now! They will not be displayed again.
          </p>
          <p style="font-size: 0.8125rem; margin-bottom: 0.75rem; color: var(--text-muted, #64748b);">
            Each backup code can only be used once to sign in if you lose access to your primary factor.
          </p>
          <div style="font-family: var(--font-mono, monospace); background: var(--code-bg, #f1f5f9); border: 1px solid var(--border-color, #cbd5e1); padding: 0.75rem; border-radius: 6px; display: grid; grid-template-columns: 1fr 1fr; gap: 0.25rem; font-size: 0.875rem; font-weight: 600;">
            ${codeList}
          </div>
          <div style="margin-top: 1rem; display: flex; gap: 0.5rem;">
            <button id="swal-copy-codes" type="button" style="flex: 1; padding: 0.4rem 0.75rem; border: 1px solid var(--border-color, #cbd5e1); background: var(--bg-surface, #fff); border-radius: 4px; cursor: pointer;">Copy all</button>
            <button id="swal-download-codes" type="button" style="flex: 1; padding: 0.4rem 0.75rem; border: 1px solid var(--border-color, #cbd5e1); background: var(--bg-surface, #fff); border-radius: 4px; cursor: pointer;">Download .txt</button>
          </div>
        </div>
      `,
      confirmButtonText: 'I have saved my backup codes',
      customClass: this.baseCustomClass(),
      didOpen: () => {
        const textContent = codes.join('\n');
        const copyBtn = document.getElementById('swal-copy-codes');
        if (copyBtn) {
          copyBtn.onclick = () => {
            navigator.clipboard.writeText(textContent);
            copyBtn.textContent = 'Copied!';
            setTimeout(() => {
              copyBtn.textContent = 'Copy all';
            }, 2000);
          };
        }
        const downloadBtn = document.getElementById('swal-download-codes');
        if (downloadBtn) {
          downloadBtn.onclick = () => {
            const blob = new Blob([textContent], { type: 'text/plain' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'backup-codes.txt';
            a.click();
            URL.revokeObjectURL(url);
          };
        }
      }
    });
  }

  async showApiError(error: any, title?: string): Promise<void> {
    const status = error?.status ?? 'Unknown Status';
    const message = error?.error?.message || error?.message || 'An error occurred while processing your request.';
    const requestId = error?.error?.requestId || error?.headers?.get?.('X-Request-Id') || 'N/A';

    const fieldErrorsObj = error?.error?.errors;
    let fieldErrorsHtml = '';
    if (fieldErrorsObj && typeof fieldErrorsObj === 'object') {
      const rows = Object.entries(fieldErrorsObj).map(
        ([field, msg]) => `<li><strong>${this.escapeHtml(field)}:</strong> ${this.escapeHtml(String(msg))}</li>`
      ).join('');
      fieldErrorsHtml = `<div style="margin-top: 0.5rem; text-align: left;"><p style="font-weight: 600; margin-bottom: 0.25rem;">Field errors:</p><ul style="margin: 0; padding-left: 1.25rem; font-size: 0.8125rem;">${rows}</ul></div>`;
    }

    const copyDetailText = JSON.stringify({ status, message, requestId, errors: fieldErrorsObj || null }, null, 2);

    await Swal.fire({
      title: title ? `${this.escapeHtml(title)} (${this.escapeHtml(String(status))})` : `Error: HTTP ${this.escapeHtml(String(status))}`,
      html: `
        <div style="text-align: left;">
          <p style="margin-bottom: 0.5rem; color: var(--text-primary); font-size: 0.9375rem;">${this.escapeHtml(message)}</p>
          ${fieldErrorsHtml}
          <div style="margin-top: 0.75rem; padding-top: 0.5rem; border-top: 1px solid var(--border-subtle, #e2e8f0); font-size: 0.75rem; color: var(--text-muted, #64748b); display: flex; justify-content: space-between; align-items: center;">
            <span>Request ID: <code>${this.escapeHtml(requestId)}</code></span>
            <button id="swal-copy-err-btn" type="button" style="padding: 0.2rem 0.5rem; font-size: 0.75rem; border: 1px solid var(--border-color, #cbd5e1); border-radius: 4px; background: var(--bg-surface, #fff); cursor: pointer;">Copy details</button>
          </div>
        </div>
      `,
      icon: 'error',
      confirmButtonText: 'Dismiss',
      customClass: this.baseCustomClass(),
      didOpen: () => {
        const copyBtn = document.getElementById('swal-copy-err-btn');
        if (copyBtn) {
          copyBtn.onclick = () => {
            navigator.clipboard.writeText(copyDetailText);
            copyBtn.textContent = 'Copied!';
            setTimeout(() => { copyBtn.textContent = 'Copy details'; }, 2000);
          };
        }
      }
    });
  }

  progress(optionsOrSteps: ProgressOptions | string[]): Promise<void> {
    const opts: ProgressOptions = Array.isArray(optionsOrSteps)
      ? { title: 'Running…', steps: optionsOrSteps }
      : optionsOrSteps;
    let subtitle = '';
    if (opts.current !== undefined && opts.total !== undefined) {
      subtitle = `Step ${opts.current} of ${opts.total}`;
    }
    if (opts.steps) {
      const stepStr = Array.isArray(opts.steps) ? opts.steps.join(' → ') : opts.steps;
      subtitle = subtitle ? `${subtitle} — ${stepStr}` : stepStr;
    }
    return Swal.fire({
      title: opts.title,
      text: subtitle,
      allowOutsideClick: false,
      allowEscapeKey: false,
      showConfirmButton: false,
      customClass: this.baseCustomClass(),
      didOpen: () => { Swal.showLoading(); }
    }).then(() => {});
  }

  async info(optionsOrText: InfoOptions | string): Promise<void> {
    const opts: InfoOptions = typeof optionsOrText === 'string'
      ? { title: 'Info', text: optionsOrText }
      : optionsOrText;
    const swalOpts: SweetAlertOptions = {
      title: opts.title,
      icon: 'info',
      confirmButtonText: 'OK',
      customClass: this.baseCustomClass()
    };
    if (opts.text) { swalOpts.text = opts.text; }
    else if (opts.html) { swalOpts.html = opts.html; }
    await Swal.fire(swalOpts);
  }

  loading(title = 'Loading...'): void {
    Swal.fire({
      title,
      allowOutsideClick: false,
      allowEscapeKey: false,
      showConfirmButton: false,
      customClass: this.baseCustomClass(),
      didOpen: () => { Swal.showLoading(); }
    });
  }

  close(): void {
    Swal.close();
  }

  private escapeHtml(unsafe: string): string {
    return unsafe
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }
}
