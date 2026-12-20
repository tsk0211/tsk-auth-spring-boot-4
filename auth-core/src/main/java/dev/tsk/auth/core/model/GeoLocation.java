package dev.tsk.auth.core.model;

/**
 * IP geolocation data attached to an auth session.
 * Fetched asynchronously at login time — never blocks the auth flow.
 * Null fields indicate data unavailable for this IP (private ranges, lookup failure, etc.).
 */
public class GeoLocation {

    private String ip;
    private String countryCode;   // ISO 3166-1 alpha-2: "GB", "US", "IN"
    private String countryName;   // "United Kingdom"
    private String region;        // "England"
    private String city;          // "London"
    private String timezone;      // "Europe/London"
    private Double latitude;
    private Double longitude;
    private String org;           // "AS12345 BT Group"

    public GeoLocation() {}

    public String getIp()          { return ip; }
    public void   setIp(String v)  { this.ip = v; }

    public String getCountryCode()            { return countryCode; }
    public void   setCountryCode(String v)    { this.countryCode = v; }

    public String getCountryName()            { return countryName; }
    public void   setCountryName(String v)    { this.countryName = v; }

    public String getRegion()                 { return region; }
    public void   setRegion(String v)         { this.region = v; }

    public String getCity()                   { return city; }
    public void   setCity(String v)           { this.city = v; }

    public String getTimezone()               { return timezone; }
    public void   setTimezone(String v)       { this.timezone = v; }

    public Double getLatitude()               { return latitude; }
    public void   setLatitude(Double v)       { this.latitude = v; }

    public Double getLongitude()              { return longitude; }
    public void   setLongitude(Double v)      { this.longitude = v; }

    public String getOrg()                    { return org; }
    public void   setOrg(String v)            { this.org = v; }

    /** Human-readable location string for the device list UI. */
    public String toDisplayString() {
        if (city != null && countryName != null) return city + ", " + countryName;
        if (countryName != null)                 return countryName;
        if (ip != null)                          return ip;
        return "Unknown location";
    }
}
