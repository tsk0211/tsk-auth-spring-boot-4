import { Injectable, signal, effect } from '@angular/core';

export type Theme = 'light' | 'dark';

@Injectable({
  providedIn: 'root'
})
export class ThemeService {
  private readonly STORAGE_KEY = 'tsk_theme';
  readonly theme = signal<Theme>(this.getInitialTheme());

  constructor() {
    effect(() => {
      const current = this.theme();
      document.documentElement.setAttribute('data-theme', current);
      try {
        localStorage.setItem(this.STORAGE_KEY, current);
      } catch {
        // Local storage might be unavailable in restricted environments
      }
    });

    // Listen to OS theme changes if user hasn't explicitly set a preference
    if (typeof window !== 'undefined' && window.matchMedia) {
      window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', (e) => {
        if (!this.hasStoredPreference()) {
          this.theme.set(e.matches ? 'dark' : 'light');
        }
      });
    }
  }

  private hasStoredPreference(): boolean {
    try {
      return !!localStorage.getItem(this.STORAGE_KEY);
    } catch {
      return false;
    }
  }

  private getInitialTheme(): Theme {
    try {
      const saved = localStorage.getItem(this.STORAGE_KEY);
      if (saved === 'light' || saved === 'dark') {
        return saved;
      }
    } catch {
      // Fallback
    }

    if (typeof window !== 'undefined' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      return 'dark';
    }
    return 'light';
  }

  isDark(): boolean {
    return this.theme() === 'dark';
  }

  toggle(): void {
    this.toggleTheme();
  }

  toggleTheme(): void {
    this.theme.update(current => (current === 'light' ? 'dark' : 'light'));
  }

  setTheme(newTheme: Theme): void {
    this.theme.set(newTheme);
  }

  clearPreference(): void {
    try {
      localStorage.removeItem(this.STORAGE_KEY);
    } catch {}
    this.theme.set(this.getInitialTheme());
  }
}
