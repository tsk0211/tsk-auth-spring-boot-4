# Subscriptions: plans, trials, quotas and renewals

`auth-subscription` keeps subscription plans in the database and decides, for every user, which plan applies and what
it allows. Admins manage plans at runtime; there is no plan file. Payment gateways (Stripe, Razorpay) renew paid plans
by themselves, and the module only records what they report.

Switch it on with `tsk.auth.subscription.enabled: true`. It needs a database: the JDBC tables (migrations V22 and V24,
run by the JPA adapter's Flyway) when there is a `JdbcTemplate`, else the MongoDB adapter's collections.

## What you get

| Feature | What it does |
|---|---|
| Plans in the database | Admins create, edit and retire plans with `/admin/subscriptions/plans`. The database is the single source of truth. |
| Plan versions | An edit (new limits or prices) adds a version. Existing subscribers keep the version they bought (`plan-change-policy: keep-version`), move on renewal (`on-renewal`) or always use the newest (`immediate`). |
| Free plan | The plan `free` (`tsk.auth.subscription.free-plan`) is created at start if missing and can't be priced or archived. A user without a paid plan is on it; there is no "no plan" state. |
| Entitlements | Each plan lists `features`. `Entitlements.has(user, "export")` answers in code; `@RequiresFeature("export")` guards a controller method. |
| Usage quotas | Each plan has `quotas`, e.g. `{"api-calls": 10000}` per billing period. `QuotaService.consume(user, "api-calls", 1)` counts and, in enforce mode, refuses past the limit. |
| Trials | A plan with `trialDays` offers one free trial per user. |
| Upgrade and downgrade | Now, or at the end of the paid period. |
| Cancel | Now, or at the end of the paid period; the user goes back to the free plan. |
| Renewals | Gateway-managed (Stripe Subscriptions, Razorpay Subscriptions). Webhooks record each renewal or failure, and a daily job catches missed webhooks. |
| Audit and notices | Every plan and subscription change is written to the subscription history and the audit trail. Every user who holds `plan:write` is told about each plan change. |

## Who manages plans

The plan and user endpoints need the permission `plan:write`. At start, OWNER and ADMIN are given it
(`tsk.auth.subscription.admin.grant-to`). Give it to any other role with the role admin API, and that role can manage
plans too and is told about plan changes. Changing the enforcement mode still needs `system:ownership`.

```
GET  /admin/subscriptions/plans                     all plans
POST /admin/subscriptions/plans                     create a plan (version 1, DRAFT unless status says ACTIVE)
GET  /admin/subscriptions/plans/{code}              a plan and all its versions
POST /admin/subscriptions/plans/{code}/versions     new limits or prices, as a new current version
PUT  /admin/subscriptions/plans/{code}/status       DRAFT, ACTIVE or ARCHIVED
GET  /admin/subscriptions/users/{userId}            a user's subscription, what login sees, and its history
PUT  /admin/subscriptions/users/{userId}            assign or change a user's plan, status or period end
GET  /admin/subscriptions/enforcement               the enforcement mode in force
PUT  /admin/subscriptions/enforcement               change it at runtime
```

A plan body, money in the currency's minor unit (paise, cents):

```json
{
  "code": "team", "name": "Team", "status": "ACTIVE",
  "maxSessions": 10, "maxApiKeys": 5,
  "features": ["export", "sso"],
  "quotas": {"api-calls": 100000},
  "trialDays": 14,
  "prices": [{"currency": "INR", "amountMinor": 99900, "interval": "month"}]
}
```

When a gateway module is on, each recurring price is first created at every gateway (a Stripe Price, a Razorpay Plan)
and the gateway ids are stored on the price. Our plan code and version stay the source of truth. If a gateway refuses,
nothing is saved.

## What a user does

Every endpoint needs a signed-in user and acts on that user only.

```
GET  /subscriptions/plans          plans open to subscribers
GET  /subscriptions/me             my subscription, what login sees, my plan and my usage
POST /subscriptions/me/checkout    {"plan": "team", "currency": "INR"}  → the gateway page to subscribe on
POST /subscriptions/me/trial       {"plan": "team"}                      → start the free trial (once)
POST /subscriptions/me/plan        {"plan": "scale", "when": "NOW"}      → upgrade or downgrade (NOW or PERIOD_END)
POST /subscriptions/me/cancel      {"atPeriodEnd": true}                 → back to the free plan
```

Nothing is granted at checkout: the plan starts when the gateway's webhook confirms the first payment.

## Renewals and failed payments

The gateway charges every period, retries cards and handles mandates (UPI AutoPay, e-mandates). Register the recurring
webhook URL in the gateway dashboard: `POST /tsk/payments/webhook/{provider}/recurring` (Stripe:
`checkout.session.completed`, `invoice.paid`, `invoice.payment_failed`, `customer.subscription.deleted`; Razorpay:
`subscription.*`). Turn it on with `tsk.payments.enabled: true` and `tsk.payments.subscription-bridge: true`.

When a renewal does not arrive:

1. **Wait** (`renewal.wait`, 3 days). The webhook may only be late. The job asks the gateway directly; if it says paid,
   the new period is recorded.
2. **Ask to pay again.** The subscription becomes `PAST_DUE` and the user gets a `SUBSCRIPTION_PAYMENT_FAILED`
   notice (emailed always, with `renewal.pay-url` when set). Login still works during the grace period.
3. **Remove.** If it is still unpaid after `renewal.retry-window` (3 days), the gateway subscription is cancelled, the
   user goes back to the free plan, and gets a `SUBSCRIPTION_REMOVED` notice telling them to fix their payment method.

The job runs every `renewal.check-interval` (1 day). With several instances, leave `renewal.job-enabled` on in one.

## Settings

```yaml
tsk:
  auth:
    subscription:
      enabled: true
      free-plan: free
      cache-ttl: 1m
      plan-change-policy: keep-version   # keep-version | on-renewal | immediate
      enforcement:
        mode: off                        # off | warn | enforce
        grace-period: 7d                 # keep it longer than wait + retry-window
        runtime-override: true
      renewal:
        wait: 3d
        retry-window: 3d
        check-interval: 1d
        batch-size: 100
        job-enabled: true
        pay-url: https://app.example.com/billing
      checkout:
        success-url: https://app.example.com/billing/done
        cancel-url: https://app.example.com/billing
      admin:
        enabled: true
        grant-to: [OWNER, ADMIN]
      self:
        enabled: true
```

The enforcement mode covers login, the session and API key limits, and quotas: in `off` mode nothing is refused, in
`warn` mode problems are logged and named in the token claim, and in `enforce` mode they are refused. A missing feature is
always refused: `@RequiresFeature` answers `403 {"error":"feature_not_in_plan"}` in every mode.

## Replacing a piece

Every piece is a Spring bean behind an interface; register your own to replace it: `PlanAdmin`, `PlanCatalog`,
`EnforcementPolicy`, `Entitlements`, `QuotaService`, `SubscriptionLifecycle`, `RenewalHandler`, `RenewalJob`,
`BillingGateway`, `SubscriptionNotifier`, `PlanChangeNotifier`, and the stores `PlanStore`, `SubscriptionStore`,
`UsageStore`.

Live Stripe and Razorpay calls have not been tested yet; they are covered by tests against recorded answers.
