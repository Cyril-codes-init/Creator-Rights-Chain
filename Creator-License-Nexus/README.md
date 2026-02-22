# digital-ip-license-engine

## Overview

`digital-ip-license-engine` is a decentralized on-chain licensing engine built in Clarity for the Stacks blockchain. It empowers digital asset creators to register intellectual property, define reusable license templates with granular access rights, grant or revoke permissions to end users, audit all access attempts through immutable usage logs, and automatically enforce compliance violations via configurable penalties and account suspensions.

The contract delivers a transparent, tamper-proof rights management layer for any digital content, media, or creative work.

---

## Features

- Register digital IP assets with royalty configuration
- Create reusable license templates with pricing, duration, and access rights
- Issue and manage per-user license grants
- Geo-restriction enforcement at the access level
- Immutable audit log of every access attempt
- Automated violation penalty system with reputation scoring
- Automatic account suspension after configurable violation thresholds
- Revenue tracking per asset across rolling billing periods
- Per-access-right permission rules per asset and template combination
- Admin-controlled global enforcement configuration

---

## Constants

### Access Rights

| Constant | Value | Description |
|---|---|---|
| `access-right-view` | `u0` | View-only access |
| `access-right-download` | `u1` | Download permission |
| `access-right-modify` | `u2` | Modification permission |
| `access-right-distribute` | `u3` | Distribution permission |
| `access-right-commercial-use` | `u4` | Commercial use permission |
| `access-right-sublicense` | `u5` | Sublicensing permission |

### License Statuses

| Constant | Value | Description |
|---|---|---|
| `license-status-active` | `u0` | License is active and valid |
| `license-status-expired` | `u1` | License has passed its expiry block |
| `license-status-suspended` | `u2` | License is temporarily suspended |
| `license-status-revoked` | `u3` | License has been permanently revoked |

### System Limits

| Constant | Value |
|---|---|
| `max-allowed-license-price` | `u1000000000` |
| `max-allowed-license-duration-blocks` | `u525600` |
| `max-allowed-usage-operations` | `u1000000` |
| `max-allowed-penalty-amount` | `u10000000` |
| `max-allowed-threshold-value` | `u100` |

---

## Data Maps

### `registered-ip-assets`
Stores all registered digital IP assets and their metadata.

Key: `{ asset-id: uint }`

Fields: `asset-owner`, `asset-creator`, `asset-title`, `asset-description`, `registered-at-block`, `total-licenses-granted`, `royalty-basis-points`, `asset-is-active`

---

### `ip-license-templates`
Stores reusable license templates defining terms, pricing, and permitted access rights.

Key: `{ template-id: uint }`

Fields: `license-type`, `template-title`, `template-description`, `license-price`, `license-duration-blocks`, `max-permitted-operations`, `permitted-access-rights`, `geo-blocked-countries`, `commercial-use-permitted`, `sublicensing-permitted`, `modifications-permitted`, `attribution-required`, `template-creator`, `template-is-active`

---

### `user-asset-licenses`
Stores individual license grants issued to specific users for specific assets.

Key: `{ asset-id: uint, license-holder: principal, template-id: uint }`

Fields: `license-issued-at-block`, `license-expires-at-block`, `license-purchase-amount`, `operations-used`, `operations-permitted`, `license-current-status`, `license-geo-restrictions`, `license-custom-terms`, `license-last-used-block`, `license-total-penalties`

---

### `asset-permission-rules`
Stores per-access-right permission rules for each asset and template combination.

Key: `{ asset-id: uint, template-id: uint, access-right-id: uint }`

Fields: `permission-is-granted`, `payment-is-required`, `per-use-fee-amount`, `daily-operation-limit`, `geo-limits-apply`, `compliance-check-required`

---

### `user-compliance-records`
Stores compliance and reputation data per user address.

Key: `{ user-address: principal }`

Fields: `lifetime-violation-count`, `most-recent-violation-block`, `total-suspension-count`, `user-is-suspended`, `suspension-expiry-block`, `user-reputation-score`, `user-active-license-count`

---

### `enforcement-event-log`
Immutable log of all enforcement actions taken by the contract.

Key: `{ enforcement-event-id: uint }`

Fields: `enforced-asset-id`, `penalized-user-address`, `violated-access-right-id`, `enforcement-action-label`, `enforcement-reason-text`, `enforcement-penalty-amount`, `enforcement-recorded-at-block`, `enforcement-initiated-by`

---

### `asset-access-audit-log`
Complete log of all asset access attempts, authorized or unauthorized.

Key: `{ audit-log-id: uint }`

Fields: `accessed-asset-id`, `accessing-user-address`, `access-template-id`, `access-right-attempted`, `access-attempted-at-block`, `user-geo-location-code`, `user-ip-address-hash`, `access-was-authorized`

---

### `asset-revenue-summary`
Period-based revenue and financial summary data per asset.

Key: `{ asset-id: uint, billing-period-id: uint }`

Fields: `period-total-revenue`, `period-license-sales-revenue`, `period-usage-fees-revenue`, `period-penalties-revenue`, `period-royalties-disbursed`, `period-transaction-count`

---

## Public Functions

### `register-digital-ip-asset`
Registers a new digital IP asset on-chain under the given owner with royalty terms.
```clarity
(register-digital-ip-asset
  (asset-id uint)
  (asset-owner principal)
  (asset-title (string-utf8 256))
  (asset-description (string-utf8 512))
  (royalty-basis-points uint))
```

- Caller must be the contract administrator or the specified asset owner.
- `royalty-basis-points` must be between `u0` and `u10000` (0% to 100%).
- `asset-id` must be a positive nonzero integer.
- `asset-title` must be non-empty.

---

### `create-ip-license-template`
Creates a new reusable license template with configurable terms and access rights.
```clarity
(create-ip-license-template
  (license-type uint)
  (template-title (string-utf8 128))
  (template-description (string-utf8 512))
  (license-price uint)
  (license-duration-blocks uint)
  (max-permitted-operations uint)
  (permitted-access-rights (list 10 uint))
  (geo-blocked-countries (list 20 (string-ascii 3)))
  (commercial-use-permitted bool)
  (sublicensing-permitted bool)
  (modifications-permitted bool)
  (attribution-required bool))
```

- Restricted to the contract administrator.
- Returns the new `template-id` on success.
- `license-type` must not exceed `license-type-subscription` (`u4`).
- `permitted-access-rights` must contain at least one entry.
- All numeric inputs are validated against their respective system caps.

---

### `issue-license-to-user`
Issues a license grant to a specified user for a given asset under a selected template.
```clarity
(issue-license-to-user
  (asset-id uint)
  (license-recipient principal)
  (template-id uint)
  (optional-custom-duration (optional uint))
  (optional-custom-terms (optional (string-utf8 512))))
```

- Caller must be the asset owner.
- `license-recipient` cannot be the contract administrator.
- A revenue summary entry is written to `asset-revenue-summary` for the current billing period (block height divided by `u1000`).
- Permission rules are initialised for each access right in the template.

---

### `revoke-issued-user-license`
Permanently revokes a user license for the specified asset and records the enforcement action.
```clarity
(revoke-issued-user-license
  (asset-id uint)
  (license-holder principal)
  (template-id uint)
  (revocation-reason-text (string-utf8 256)))
```

- Caller must be the asset owner.
- Sets license status to `license-status-revoked`.
- Writes an enforcement event to the log.

---

### `suspend-issued-user-license`
Temporarily suspends a user license and records the enforcement action.
```clarity
(suspend-issued-user-license
  (asset-id uint)
  (license-holder principal)
  (template-id uint)
  (suspension-duration-blocks uint)
  (suspension-reason-text (string-utf8 256)))
```

- Caller must be the asset owner.
- Sets license status to `license-status-suspended`.
- Writes an enforcement event to the log.

---

### `record-asset-access`
Records an asset access attempt, writes an audit entry, enforces geo-restrictions, increments the usage counter on success, and applies a compliance penalty on failure.
```clarity
(record-asset-access
  (asset-id uint)
  (template-id uint)
  (access-right-id uint)
  (geo-location (optional (string-ascii 3))))
```

- Called by the end user.
- `geo-location`, if provided, must be exactly 3 ASCII characters.
- On unauthorized access, a violation penalty is applied and the enforcement log is updated.
- Automatic account suspension is triggered when the user's violation count reaches the configured threshold.

---

### Admin Configuration Functions

| Function | Description |
|---|---|
| `set-enforcement-system-active-state (bool)` | Enable or disable the global enforcement system |
| `set-global-default-penalty-amount (uint)` | Update the default penalty applied to violations |
| `set-violation-suspension-threshold (uint)` | Set the violation count required before automatic suspension |
| `set-default-suspension-duration-blocks (uint)` | Set the default suspension duration in blocks |

All admin functions are restricted to `contract-administrator`.

---

## Read-Only Functions

| Function | Returns |
|---|---|
| `get-registered-ip-asset (asset-id)` | Full metadata for a registered IP asset |
| `get-ip-license-template (template-id)` | Full configuration of a license template |
| `get-user-license-record (asset-id, license-holder, template-id)` | License record for a user/asset/template combination |
| `get-asset-permission-rule (asset-id, template-id, access-right-id)` | Permission rule for a specific access right |
| `get-user-compliance-record (user-address)` | Compliance and reputation data for a user |
| `get-enforcement-event (enforcement-event-id)` | A single enforcement event log entry |
| `get-audit-log-entry (audit-log-id)` | A single access audit log entry |
| `get-asset-revenue-summary (asset-id, billing-period-id)` | Revenue summary for a billing period |
| `check-user-is-authorized (asset-id, user-address, template-id, access-right-id)` | Boolean authorization check for a user |
| `get-global-system-configuration` | Current global enforcement configuration variables |

---

## Error Codes

| Constant | Code | Description |
|---|---|---|
| `ERR-UNAUTHORIZED-ACCESS` | `u2000` | Caller is not permitted to perform this action |
| `ERR-ASSET-NOT-FOUND` | `u2001` | The requested asset or license record does not exist |
| `ERR-INVALID-LICENSE-TYPE` | `u2006` | License type or template is invalid or inactive |
| `ERR-INVALID-OPERATION` | `u2009` | The operation cannot be completed (e.g. royalty out of range) |
| `ERR-INVALID-INPUT-PARAMETER` | `u2013` | One or more input parameters failed validation |

---

## Access Control

| Role | Permissions |
|---|---|
| `contract-administrator` | Deploy-time constant set to `tx-sender`. Can create templates, configure global enforcement settings, and call all admin functions. |
| Asset Owner | Can register assets, issue licenses, revoke licenses, and suspend licenses for assets they own. |
| End User | Can call `record-asset-access` to consume a license and log access attempts. |

---

## Billing Periods

Revenue is tracked in rolling windows computed as `(/ stacks-block-height u1000)`. Each billing period spans approximately 1,000 blocks, which at a 10-minute block time equates to roughly 7 days.

---

## Reputation System

Each user starts with a reputation score of `u1000`. Every verified violation deducts `u50` from the score (floored at `u0`). Once a user accumulates violations equal to or exceeding the configured `violation-count-before-suspension` threshold (default `u5`), their account is automatically suspended for `default-suspension-duration-blocks` (default `u14400` blocks, approximately 100 days).

---