package dev.tsk.auth.autoconfigure.properties;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.Geolocation}; use that type in application code.
 */
public class GeolocationSettings {
    /** Default false — enables async IP geolocation via ipapi.co on login. */
    private boolean enabled = false;
    /** How long to cache geo results per IP (avoids repeat API calls). */
    private int cacheTtlHours = 24;

    public boolean isEnabled()            { return enabled; }
    public void    setEnabled(boolean v)  { this.enabled = v; }

    public int  getCacheTtlHours()        { return cacheTtlHours; }
    public void setCacheTtlHours(int v)   { this.cacheTtlHours = v; }
}
