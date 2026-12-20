import { ComponentFixture, TestBed } from '@angular/core/testing';
import { SchemaFormComponent } from './schema-form.component';
import { Field } from '../../catalog/feature.types';
import { AuthStore } from '../../core/auth.store';

describe('SchemaFormComponent', () => {
  let component: SchemaFormComponent;
  let fixture: ComponentFixture<SchemaFormComponent>;

  const testFields: Field[] = [
    { name: 'username', label: 'Username', type: 'string', required: true },
    { name: 'age', label: 'Age', type: 'number', required: false, defaultValue: 25 },
    { name: 'config', label: 'Config JSON', type: 'json', required: false }
  ];

  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [SchemaFormComponent],
      providers: [AuthStore]
    });

    fixture = TestBed.createComponent(SchemaFormComponent);
    component = fixture.componentInstance;
    component.fields = testFields;
    component.model = {};
    fixture.detectChanges();
  });

  it('should initialize and apply default values', () => {
    expect(component).toBeTruthy();
    expect(component.model['age']).toBe(25);
  });

  it('should fail validation when required field is empty', () => {
    component.model['username'] = '';
    const isValid = component.validate();
    expect(isValid).toBeFalse();
    expect(component.errors['username']).toContain('Username is required');
  });

  it('should pass validation when required field is provided', () => {
    component.model['username'] = 'valid_user';
    const isValid = component.validate();
    expect(isValid).toBeTrue();
    expect(component.errors['username']).toBeUndefined();
  });

  it('should validate JSON syntax errors in json fields', () => {
    component.onJsonChange(testFields[2], '{ invalid json');
    expect(component.errors['config']).toBe('Invalid JSON syntax');
    expect(component.isValid()).toBeFalse();

    component.onJsonChange(testFields[2], '{"valid": true}');
    expect(component.errors['config']).toBeUndefined();
    expect(component.model['config']).toEqual({ valid: true });
  });
});
