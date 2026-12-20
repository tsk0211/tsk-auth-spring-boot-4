import { TestBed } from '@angular/core/testing';
import { NotifyService } from './notify.service';
import Swal from 'sweetalert2';

describe('NotifyService', () => {
  let service: NotifyService;
  let fireSpy: jasmine.Spy;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [NotifyService]
    });
    service = TestBed.inject(NotifyService);
    fireSpy = spyOn(Swal, 'fire');
  });

  afterEach(() => {
    Swal.close();
  });

  it('should be created', () => {
    expect(service).toBeTruthy();
  });

  it('should trigger toast notification', () => {
    service.toast('success', 'Operation completed');
    expect(fireSpy).toHaveBeenCalled();
    const args = fireSpy.calls.mostRecent().args[0];
    expect(args.toast).toBeTrue();
    expect(args.icon).toBe('success');
    expect(args.text).toBe('Operation completed');
  });

  it('confirm should return true when confirmed', async () => {
    fireSpy.and.returnValue(Promise.resolve({ isConfirmed: true, isDenied: false, isDismissed: false }));
    const result = await service.confirm({ title: 'Delete?', text: 'Are you sure?', danger: true });
    expect(result).toBeTrue();
    const args = fireSpy.calls.mostRecent().args[0];
    expect(args.icon).toBe('warning');
    expect(args.focusCancel).toBeTrue();
  });

  it('confirm should return false when dismissed', async () => {
    fireSpy.and.returnValue(Promise.resolve({ isConfirmed: false, isDenied: false, isDismissed: true }));
    const result = await service.confirm({ title: 'Leave?', text: 'Unsaved changes' });
    expect(result).toBeFalse();
  });

  it('prompt should return value if confirmed', async () => {
    fireSpy.and.returnValue(Promise.resolve({ isConfirmed: true, value: 'new-pin' }));
    const result = await service.prompt({ title: 'Enter PIN' });
    expect(result).toBe('new-pin');
  });

  it('codePrompt should configure numeric input and length', async () => {
    fireSpy.and.returnValue(Promise.resolve({ isConfirmed: true, value: '123456' }));
    const result = await service.codePrompt({ title: 'Enter TOTP', length: 6 });
    expect(result).toBe('123456');
    const args = fireSpy.calls.mostRecent().args[0];
    expect(args.inputAttributes.inputmode).toBe('numeric');
    expect(args.inputAttributes.maxlength).toBe('6');
  });

  it('showApiError should never display tokens, passwords or secrets', async () => {
    fireSpy.and.returnValue(Promise.resolve({ isConfirmed: true }));
    const errorObj = {
      status: 400,
      error: {
        message: 'Validation failed',
        accessToken: 'SUPER_SECRET_TOKEN',
        refreshToken: 'SUPER_SECRET_REFRESH',
        password: 'SUPER_SECRET_PASSWORD',
        requestId: 'req-12345',
        errors: {
          email: 'Invalid email address'
        }
      }
    };

    await service.showApiError(errorObj);
    expect(fireSpy).toHaveBeenCalled();
    const args = fireSpy.calls.mostRecent().args[0];
    const htmlContent = args.html as string;
    
    // Ensure status, message, field errors and requestId are present
    expect(htmlContent).toContain('Validation failed');
    expect(htmlContent).toContain('req-12345');
    expect(htmlContent).toContain('Invalid email address');

    // Ensure tokens / passwords are NOT present in HTML or dialog
    expect(htmlContent).not.toContain('SUPER_SECRET_TOKEN');
    expect(htmlContent).not.toContain('SUPER_SECRET_REFRESH');
    expect(htmlContent).not.toContain('SUPER_SECRET_PASSWORD');
  });
});
