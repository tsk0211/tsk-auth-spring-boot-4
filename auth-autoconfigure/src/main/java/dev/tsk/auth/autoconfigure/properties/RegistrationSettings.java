package dev.tsk.auth.autoconfigure.properties;

/** Limits on creating accounts ({@code tsk.auth.registration.*}). */
public class RegistrationSettings {
    /**
     * Sign-ups allowed per client address within {@link #window}; past it the answer is 429 with a Retry-After header.
     * The default is generous (a shared office or mobile network is one address). 0 switches it off.
     */
    private int maxPerIp = 20;
    private java.time.Duration window = java.time.Duration.ofHours(1);

    public int getMaxPerIp() { return maxPerIp; }
    public void setMaxPerIp(int v) { this.maxPerIp = v; }
    public java.time.Duration getWindow() { return window; }
    public void setWindow(java.time.Duration v) { this.window = v; }
}
