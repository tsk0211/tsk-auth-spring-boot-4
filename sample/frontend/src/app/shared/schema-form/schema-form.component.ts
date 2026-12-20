import { Component, Input, Output, EventEmitter, OnInit, OnChanges, SimpleChanges, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Field } from '../../catalog/feature.types';
import { AuthStore } from '../../core/auth.store';

@Component({
  selector: 'app-schema-form',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <div class="schema-form-grid">
      @for (field of fields; track field.name) {
        <div class="form-field" [class.field-required]="field.required">
          <label [for]="'field-' + field.name" class="field-label">
            {{ field.label || field.name }}
            @if (field.required) {
              <span class="required-star">*</span>
            }
          </label>

          @switch (field.type) {
            @case ('boolean') {
              <div class="checkbox-container">
                <input 
                  type="checkbox" 
                  [id]="'field-' + field.name" 
                  [(ngModel)]="model[field.name]" 
                  (ngModelChange)="onValueChange(field)"
                />
                <span class="field-desc">{{ field.description || field.placeholder }}</span>
              </div>
            }

            @case ('select') {
              <select 
                [id]="'field-' + field.name" 
                [(ngModel)]="model[field.name]" 
                (ngModelChange)="onValueChange(field)"
                class="form-select"
              >
                @for (opt of field.options; track opt.value) {
                  <option [value]="opt.value">{{ opt.label }}</option>
                }
              </select>
            }

            @case ('password') {
              <input 
                type="password" 
                [id]="'field-' + field.name" 
                [(ngModel)]="model[field.name]" 
                (ngModelChange)="onValueChange(field)"
                [placeholder]="field.placeholder || ''"
                class="form-input"
              />
            }

            @case ('number') {
              <input 
                type="number" 
                [id]="'field-' + field.name" 
                [(ngModel)]="model[field.name]" 
                (ngModelChange)="onValueChange(field)"
                [placeholder]="field.placeholder || ''"
                class="form-input"
              />
            }

            @case ('json') {
              <textarea 
                [id]="'field-' + field.name" 
                [ngModel]="formatJson(model[field.name])" 
                (ngModelChange)="onJsonChange(field, $event)"
                [placeholder]="field.placeholder || '{}'"
                rows="3"
                class="form-textarea json-textarea"
              ></textarea>
            }

            @default {
              <input 
                type="text" 
                [id]="'field-' + field.name" 
                [(ngModel)]="model[field.name]" 
                (ngModelChange)="onValueChange(field)"
                [placeholder]="field.placeholder || ''"
                class="form-input"
              />
            }
          }

          @if (errors[field.name]) {
            <div class="field-error">{{ errors[field.name] }}</div>
          }
          @if (field.description && field.type !== 'boolean') {
            <div class="field-hint">{{ field.description }}</div>
          }
        </div>
      }
    </div>
  `,
  styles: [`
    .schema-form-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
      gap: 1rem;
    }

    .form-field {
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
    }

    .field-label {
      font-size: 0.8125rem;
      font-weight: 600;
      color: var(--text-secondary);
    }

    .required-star {
      color: var(--danger);
      margin-left: 2px;
    }

    .form-input, .form-select, .form-textarea {
      padding: 0.4rem 0.6rem;
      font-size: 0.8125rem;
      border: 1px solid var(--border-color);
      border-radius: 6px;
      background: var(--bg-surface);
      color: var(--text-primary);
    }

    .json-textarea {
      font-family: var(--font-mono);
      font-size: 0.75rem;
    }

    .checkbox-container {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.4rem 0;
    }

    .field-error {
      font-size: 0.75rem;
      color: var(--danger);
      font-weight: 500;
    }

    .field-hint {
      font-size: 0.7rem;
      color: var(--text-muted);
    }
  `]
})
export class SchemaFormComponent implements OnInit, OnChanges {
  private authStore = inject(AuthStore);

  @Input() fields: Field[] = [];
  @Input() model: Record<string, any> = {};
  @Input() fillFrom?: Record<string, string>;

  @Output() modelChange = new EventEmitter<Record<string, any>>();
  @Output() validChange = new EventEmitter<boolean>();

  errors: Record<string, string> = {};

  ngOnInit(): void {
    this.applyFillFrom();
    this.applyDefaults();
    this.validate();
  }

  ngOnChanges(changes: SimpleChanges): void {
    if (changes['fields'] || changes['fillFrom']) {
      this.applyFillFrom();
      this.applyDefaults();
      this.validate();
    }
  }

  private applyFillFrom(): void {
    if (!this.fillFrom) return;
    for (const [fieldName, sourcePath] of Object.entries(this.fillFrom)) {
      if (this.model[fieldName] === undefined || this.model[fieldName] === '') {
        const val = this.resolveStateValue(sourcePath);
        if (val !== undefined && val !== null) {
          this.model[fieldName] = val;
        }
      }
    }
  }

  private resolveStateValue(path: string): any {
    if (path === 'session.userId') return this.authStore.user()?.userId;
    if (path === 'session.sessionId') return this.authStore.sessionId();
    if (path === 'session.email') return this.authStore.user()?.email;
    if (path === 'pendingLogin.loginId') return this.authStore.pendingLogin()?.loginId;
    return undefined;
  }

  private applyDefaults(): void {
    for (const field of this.fields) {
      if (this.model[field.name] === undefined) {
        if (field.defaultValue !== undefined) {
          this.model[field.name] = field.defaultValue;
        } else if (field.type === 'boolean') {
          this.model[field.name] = false;
        }
      }
    }
  }

  onValueChange(field: Field): void {
    this.validateField(field);
    this.modelChange.emit(this.model);
    this.validChange.emit(this.isValid());
  }

  onJsonChange(field: Field, textVal: string): void {
    try {
      if (!textVal.trim()) {
        this.model[field.name] = null;
        delete this.errors[field.name];
      } else {
        this.model[field.name] = JSON.parse(textVal);
        delete this.errors[field.name];
      }
    } catch {
      this.errors[field.name] = 'Invalid JSON syntax';
    }
    this.validateField(field);
    this.modelChange.emit(this.model);
    this.validChange.emit(this.isValid());
  }

  formatJson(val: any): string {
    if (val === undefined || val === null) return '';
    if (typeof val === 'string') return val;
    return JSON.stringify(val, null, 2);
  }

  validate(): boolean {
    this.errors = {};
    for (const field of this.fields) {
      this.validateField(field);
    }
    const valid = this.isValid();
    this.validChange.emit(valid);
    return valid;
  }

  private validateField(field: Field): void {
    const val = this.model[field.name];
    if (field.required) {
      if (val === undefined || val === null || val === '') {
        this.errors[field.name] = `${field.label || field.name} is required`;
        return;
      }
    }
    if (this.errors[field.name] && this.errors[field.name] !== 'Invalid JSON syntax') {
      delete this.errors[field.name];
    }
  }

  isValid(): boolean {
    return Object.keys(this.errors).length === 0;
  }
}
