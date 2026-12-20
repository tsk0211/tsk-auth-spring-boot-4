package dev.tsk.auth.subscription;

import dev.tsk.auth.subscription.enforce.EnforcementMode;
import dev.tsk.auth.subscription.enforce.PlanChangePolicy;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Settings under {@code tsk.auth.subscription}. Plans themselves live only in the database; admins manage them at runtime.
 * <pre>
 * tsk.auth.subscription:
 *   enabled: true
 *   free-plan: free                 # the plan everyone without a paid plan is on; created at start if missing
 *   cache-ttl: 1m                   # how long plans are cached in memory
 *   plan-change-policy: keep-version
 *   enforcement:
 *     mode: off                     # off | warn | enforce
 *     grace-period: 7d              # after a period ends, login still works this long (PAST_DUE)
 *     runtime-override: true        # admins may change the mode at runtime
 *   renewal:
 *     wait: 3d                      # after a period ends, how long to wait for the renewal webhook before asking to pay again
 *     retry-window: 3d              # after asking, how long the user has to pay before the plan is removed
 *     check-interval: 1d            # how often the renewal job runs
 *     batch-size: 100
 *     job-enabled: true             # with several instances, leave it on in one only
 *     pay-url:                      # link put in the "please pay again" notice
 *   checkout:
 *     success-url:                  # where the gateway sends the buyer back (gateway defaults when empty)
 *     cancel-url:
 *   admin:
 *     enabled: true                 # the /admin/subscriptions endpoints (plan:write)
 *     grant-to: [OWNER, ADMIN]      # roles given plan:write at start
 *   self:
 *     enabled: true                 # the /subscriptions endpoints for signed-in users
 * </pre>
 */
@ConfigurationProperties(prefix = "tsk.auth.subscription")
public class TskSubscriptionProperties {

    private String freePlan = "free";
    private Duration cacheTtl = Duration.ofMinutes(1);
    private PlanChangePolicy planChangePolicy = PlanChangePolicy.KEEP_VERSION;
    private int historyLimit = 50;
    private final Enforcement enforcement = new Enforcement();
    private final Renewal renewal = new Renewal();
    private final Checkout checkout = new Checkout();
    private final Admin admin = new Admin();
    private final Self self = new Self();

    public String getFreePlan()                      { return freePlan; }
    public void setFreePlan(String v)                { this.freePlan = v; }
    public Duration getCacheTtl()                    { return cacheTtl; }
    public void setCacheTtl(Duration v)              { this.cacheTtl = v; }
    public PlanChangePolicy getPlanChangePolicy()    { return planChangePolicy; }
    public void setPlanChangePolicy(PlanChangePolicy v) { this.planChangePolicy = v; }
    public int getHistoryLimit()                     { return historyLimit; }
    public void setHistoryLimit(int v)               { this.historyLimit = v; }
    public Enforcement getEnforcement()              { return enforcement; }
    public Renewal getRenewal()                      { return renewal; }
    public Checkout getCheckout()                    { return checkout; }
    public Admin getAdmin()                          { return admin; }
    public Self getSelf()                            { return self; }

    public static class Enforcement {
        private EnforcementMode mode = EnforcementMode.OFF;
        private Duration gracePeriod = Duration.ofDays(7);
        private boolean runtimeOverride = true;

        public EnforcementMode getMode()             { return mode; }
        public void setMode(EnforcementMode v)       { this.mode = v; }
        public Duration getGracePeriod()             { return gracePeriod; }
        public void setGracePeriod(Duration v)       { this.gracePeriod = v; }
        public boolean isRuntimeOverride()           { return runtimeOverride; }
        public void setRuntimeOverride(boolean v)    { this.runtimeOverride = v; }
    }

    public static class Renewal {
        private Duration wait = Duration.ofDays(3);
        private Duration retryWindow = Duration.ofDays(3);
        private Duration checkInterval = Duration.ofDays(1);
        private int batchSize = 100;
        private boolean jobEnabled = true;
        private String payUrl;

        public Duration getWait()                    { return wait; }
        public void setWait(Duration v)              { this.wait = v; }
        public Duration getRetryWindow()             { return retryWindow; }
        public void setRetryWindow(Duration v)       { this.retryWindow = v; }
        public Duration getCheckInterval()           { return checkInterval; }
        public void setCheckInterval(Duration v)     { this.checkInterval = v; }
        public int getBatchSize()                    { return batchSize; }
        public void setBatchSize(int v)              { this.batchSize = v; }
        public boolean isJobEnabled()                { return jobEnabled; }
        public void setJobEnabled(boolean v)         { this.jobEnabled = v; }
        public String getPayUrl()                    { return payUrl; }
        public void setPayUrl(String v)              { this.payUrl = v; }
    }

    public static class Checkout {
        private String successUrl;
        private String cancelUrl;

        public String getSuccessUrl()                { return successUrl; }
        public void setSuccessUrl(String v)          { this.successUrl = v; }
        public String getCancelUrl()                 { return cancelUrl; }
        public void setCancelUrl(String v)           { this.cancelUrl = v; }
    }

    public static class Admin {
        private boolean enabled = true;
        private List<String> grantTo = new ArrayList<>(List.of("OWNER", "ADMIN"));

        public boolean isEnabled()                   { return enabled; }
        public void setEnabled(boolean v)            { this.enabled = v; }
        public List<String> getGrantTo()             { return grantTo; }
        public void setGrantTo(List<String> v)       { this.grantTo = v; }
    }

    public static class Self {
        private boolean enabled = true;

        public boolean isEnabled()                   { return enabled; }
        public void setEnabled(boolean v)            { this.enabled = v; }
    }
}
