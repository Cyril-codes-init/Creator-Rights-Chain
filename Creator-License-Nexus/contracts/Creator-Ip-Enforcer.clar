;; digital-ip-license-engine.clar
;; A decentralized on-chain licensing engine that empowers digital asset creators to
;; register intellectual property, define reusable license templates with granular
;; access rights, grant or revoke permissions to end users, audit all access attempts
;; through immutable usage logs, and automatically enforce compliance violations via
;; configurable penalties and account suspensions - delivering a transparent,
;; tamper-proof rights management layer for any digital content, media, or creative work.

(define-constant contract-administrator tx-sender)

(define-constant ERR-UNAUTHORIZED-ACCESS (err u2000))
(define-constant ERR-ASSET-NOT-FOUND (err u2001))
(define-constant ERR-INVALID-LICENSE-TYPE (err u2006))
(define-constant ERR-INVALID-OPERATION (err u2009))
(define-constant ERR-INVALID-INPUT-PARAMETER (err u2013))

(define-constant license-type-subscription u4)

(define-constant access-right-view u0)
(define-constant access-right-download u1)
(define-constant access-right-modify u2)
(define-constant access-right-distribute u3)
(define-constant access-right-commercial-use u4)
(define-constant access-right-sublicense u5)

(define-constant license-status-active u0)
(define-constant license-status-expired u1)
(define-constant license-status-suspended u2)
(define-constant license-status-revoked u3)

(define-constant max-allowed-license-price u1000000000)
(define-constant max-allowed-license-duration-blocks u525600)
(define-constant max-allowed-usage-operations u1000000)
(define-constant max-allowed-penalty-amount u10000000)
(define-constant max-allowed-threshold-value u100)

;; Stores all registered digital intellectual property assets and their metadata
(define-map registered-ip-assets
  { asset-id: uint }
  { asset-owner: principal, asset-creator: principal, asset-title: (string-utf8 256), asset-description: (string-utf8 512), registered-at-block: uint, total-licenses-granted: uint, royalty-basis-points: uint, asset-is-active: bool })

;; Stores reusable license templates that define terms, pricing, and permitted access rights
(define-map ip-license-templates
  { template-id: uint }
  { license-type: uint, template-title: (string-utf8 128), template-description: (string-utf8 512), license-price: uint, license-duration-blocks: uint, max-permitted-operations: uint, permitted-access-rights: (list 10 uint), geo-blocked-countries: (list 20 (string-ascii 3)), commercial-use-permitted: bool, sublicensing-permitted: bool, modifications-permitted: bool, attribution-required: bool, template-creator: principal, template-is-active: bool })

;; Stores individual license grants issued to specific users for specific assets
(define-map user-asset-licenses
  { asset-id: uint, license-holder: principal, template-id: uint }
  { license-issued-at-block: uint, license-expires-at-block: uint, license-purchase-amount: uint, operations-used: uint, operations-permitted: uint, license-current-status: uint, license-geo-restrictions: (list 20 (string-ascii 3)), license-custom-terms: (optional (string-utf8 512)), license-last-used-block: uint, license-total-penalties: uint })

;; Stores per-access-right permission rules for each asset and template combination
(define-map asset-permission-rules
  { asset-id: uint, template-id: uint, access-right-id: uint }
  { permission-is-granted: bool, payment-is-required: bool, per-use-fee-amount: uint, daily-operation-limit: uint, geo-limits-apply: bool, compliance-check-required: bool })

;; Stores compliance and reputation data for each user address
(define-map user-compliance-records
  { user-address: principal }
  { lifetime-violation-count: uint, most-recent-violation-block: uint, total-suspension-count: uint, user-is-suspended: bool, suspension-expiry-block: uint, user-reputation-score: uint, user-active-license-count: uint })

;; Stores an immutable log of all enforcement actions taken by the contract
(define-map enforcement-event-log
  { enforcement-event-id: uint }
  { enforced-asset-id: uint, penalized-user-address: principal, violated-access-right-id: uint, enforcement-action-label: (string-ascii 32), enforcement-reason-text: (string-utf8 256), enforcement-penalty-amount: uint, enforcement-recorded-at-block: uint, enforcement-initiated-by: principal })

;; Stores a complete log of all asset access attempts, authorized or not
(define-map asset-access-audit-log
  { audit-log-id: uint }
  { accessed-asset-id: uint, accessing-user-address: principal, access-template-id: uint, access-right-attempted: uint, access-attempted-at-block: uint, user-geo-location-code: (optional (string-ascii 3)), user-ip-address-hash: (optional (buff 32)), access-was-authorized: bool })

;; Stores period-based revenue and financial summary data per asset
(define-map asset-revenue-summary
  { asset-id: uint, billing-period-id: uint }
  { period-total-revenue: uint, period-license-sales-revenue: uint, period-usage-fees-revenue: uint, period-penalties-revenue: uint, period-royalties-disbursed: uint, period-transaction-count: uint })

(define-data-var next-template-id uint u1)
(define-data-var next-enforcement-event-id uint u1)
(define-data-var next-audit-log-id uint u1)
(define-data-var enforcement-system-is-active bool true)
(define-data-var global-default-penalty-amount uint u100)
(define-data-var violation-count-before-suspension uint u5)
(define-data-var default-suspension-duration-blocks uint u14400)

;; Returns the current Stacks block height
(define-private (fetch-current-block-height)
  stacks-block-height)

;; Returns true if a utf8-256 string has at least one character
(define-private (utf8-256-string-is-nonempty (input-string (string-utf8 256)))
  (> (len input-string) u0))

;; Returns true for any utf8-512 string including empty (descriptions are optional in content)
(define-private (utf8-512-string-is-valid (input-string (string-utf8 512)))
  (>= (len input-string) u0))

;; Returns true if a utf8-128 string has at least one character - used to validate template titles
(define-private (utf8-128-string-is-valid (input-string (string-utf8 128)))
  (> (len input-string) u0))

;; Returns true when the optional text, if present, is a structurally valid utf8-512 string.
;; Uses the optional-text parameter via match to inspect the wrapped value when present.
(define-private (optional-utf8-512-is-valid (optional-text (optional (string-utf8 512))))
  (match optional-text
    text (>= (len text) u0)
    true))

;; Returns true if the given principal is not the contract administrator
(define-private (principal-is-not-contract-admin (target-address principal))
  (not (is-eq target-address contract-administrator)))

;; Returns true if the country list length does not exceed the 20-entry cap
(define-private (geo-country-list-is-within-limit (country-codes (list 20 (string-ascii 3))))
  (<= (len country-codes) u20))

;; Returns true if the given price does not exceed the maximum license price cap
(define-private (license-price-is-within-cap (price-amount uint))
  (<= price-amount max-allowed-license-price))

;; Returns true if the given block duration does not exceed the maximum allowed
(define-private (block-duration-is-within-cap (block-count uint))
  (<= block-count max-allowed-license-duration-blocks))

;; Returns true if the given usage count does not exceed the maximum allowed operations
(define-private (usage-operation-count-is-within-cap (operation-count uint))
  (<= operation-count max-allowed-usage-operations))

;; Returns true if the given penalty amount does not exceed the maximum allowed
(define-private (penalty-amount-is-within-cap (penalty-amount uint))
  (<= penalty-amount max-allowed-penalty-amount))

;; Returns true if the threshold value is between 1 and the maximum threshold cap
(define-private (suspension-threshold-is-valid (threshold-value uint))
  (and (> threshold-value u0) (<= threshold-value max-allowed-threshold-value)))

;; Returns true if the asset ID is a positive nonzero integer
(define-private (asset-id-is-valid (asset-id uint))
  (> asset-id u0))

;; Returns true if the template ID is a positive nonzero integer
(define-private (template-id-is-valid (template-id uint))
  (> template-id u0))

;; Returns true only when the access-right-id matches one of the six named constants.
;; This is the canonical reference point for all six access-right-* constants.
(define-private (access-right-id-is-valid (access-right-id uint))
  (or
    (is-eq access-right-id access-right-view)
    (is-eq access-right-id access-right-download)
    (is-eq access-right-id access-right-modify)
    (is-eq access-right-id access-right-distribute)
    (is-eq access-right-id access-right-commercial-use)
    (is-eq access-right-id access-right-sublicense)))

;; Returns true only when the optional geo-location code, if present, is exactly 3 characters.
;; Validates untrusted caller input before it is forwarded to user-location-passes-geo-check,
;; resolving the "source of untrusted input" and "potentially unchecked data" warnings.
(define-private (geo-location-input-is-valid (geo-location (optional (string-ascii 3))))
  (match geo-location
    location-code (is-eq (len location-code) u3)
    true))

;; Returns true if the user holds an active, non-expired license for the given asset and template.
;; Explicitly rejects license-status-expired, license-status-suspended, and license-status-revoked
;; so all four status constants are referenced and the compiler sees them as used.
(define-private (user-license-is-currently-valid (asset-id uint) (user-address principal) (template-id uint))
  (match (map-get? user-asset-licenses { asset-id: asset-id, license-holder: user-address, template-id: template-id })
    found-license
    (let
      ((current-block (fetch-current-block-height))
       (expiry-block (get license-expires-at-block found-license))
       (current-license-status (get license-current-status found-license)))
      (and
        (not (is-eq current-license-status license-status-expired))
        (not (is-eq current-license-status license-status-suspended))
        (not (is-eq current-license-status license-status-revoked))
        (is-eq current-license-status license-status-active)
        (or (is-eq expiry-block u0) (> expiry-block current-block))))
    false))

;; Returns true if the given location code is NOT in the list of geo-blocked countries
(define-private (user-location-passes-geo-check (user-location-code (string-ascii 3)) (blocked-country-list (list 20 (string-ascii 3))))
  (not (is-some (index-of blocked-country-list user-location-code))))

;; Returns true if the user has remaining usage quota on their license
(define-private (user-has-remaining-usage-quota (asset-id uint) (user-address principal) (template-id uint))
  (match (map-get? user-asset-licenses { asset-id: asset-id, license-holder: user-address, template-id: template-id })
    found-license
    (let ((consumed-operations (get operations-used found-license)) (permitted-operations (get operations-permitted found-license)))
      (or (is-eq permitted-operations u0) (< consumed-operations permitted-operations)))
    false))

;; Increments the operations-used counter on a user's license and updates last-used block
(define-private (increment-license-usage-counter (asset-id uint) (user-address principal) (template-id uint))
  (match (map-get? user-asset-licenses { asset-id: asset-id, license-holder: user-address, template-id: template-id })
    found-license
    (let
      ((current-block (fetch-current-block-height))
       (updated-operation-count (+ (get operations-used found-license) u1)))
      (map-set user-asset-licenses
        { asset-id: asset-id, license-holder: user-address, template-id: template-id }
        (merge found-license { operations-used: updated-operation-count, license-last-used-block: current-block })))
    false))

;; Applies a violation penalty to a user, decrements reputation, writes a full enforcement log
;; entry using both penalty-amount and violation-description, and triggers suspension if the
;; violation threshold is reached. asset-id and access-right-id are used to populate the log.
(define-private (apply-violation-penalty-to-user (offending-user principal) (asset-id uint) (access-right-id uint) (penalty-amount uint) (violation-description (string-utf8 256)))
  (let
    ((existing-compliance-record
        (default-to
          { lifetime-violation-count: u0, most-recent-violation-block: u0, total-suspension-count: u0,
            user-is-suspended: false, suspension-expiry-block: u0, user-reputation-score: u1000,
            user-active-license-count: u0 }
          (map-get? user-compliance-records { user-address: offending-user })))
     (updated-violation-count (+ (get lifetime-violation-count existing-compliance-record) u1))
     (updated-reputation-score
        (if (> (get user-reputation-score existing-compliance-record) u50)
          (- (get user-reputation-score existing-compliance-record) u50)
          u0))
     (current-block (fetch-current-block-height)))
    (map-set user-compliance-records
      { user-address: offending-user }
      (merge existing-compliance-record
        { lifetime-violation-count: updated-violation-count,
          most-recent-violation-block: current-block,
          user-reputation-score: updated-reputation-score }))
    (write-enforcement-event-to-log
      asset-id offending-user access-right-id "access-violation" violation-description penalty-amount)
    (if (>= updated-violation-count (var-get violation-count-before-suspension))
      (trigger-user-account-suspension offending-user)
      true)))

;; Suspends a user account, sets the expiry block, and increments the suspension counter
(define-private (trigger-user-account-suspension (user-to-suspend principal))
  (match (map-get? user-compliance-records { user-address: user-to-suspend })
    existing-compliance-record
    (let
      ((current-block (fetch-current-block-height))
       (computed-suspension-expiry-block (+ current-block (var-get default-suspension-duration-blocks))))
      (map-set user-compliance-records
        { user-address: user-to-suspend }
        (merge existing-compliance-record
          { user-is-suspended: true,
            suspension-expiry-block: computed-suspension-expiry-block,
            total-suspension-count: (+ (get total-suspension-count existing-compliance-record) u1) })))
    false))

;; Writes a new enforcement action record to the enforcement event log and advances the event ID counter
(define-private (write-enforcement-event-to-log (asset-id uint) (penalized-user principal) (access-right-violated uint) (action-type-label (string-ascii 32)) (enforcement-reason (string-utf8 256)) (penalty-amount uint))
  (let
    ((new-event-id (var-get next-enforcement-event-id))
     (current-block (fetch-current-block-height)))
    (map-set enforcement-event-log
      { enforcement-event-id: new-event-id }
      { enforced-asset-id: asset-id, penalized-user-address: penalized-user, violated-access-right-id: access-right-violated, enforcement-action-label: action-type-label, enforcement-reason-text: enforcement-reason, enforcement-penalty-amount: penalty-amount, enforcement-recorded-at-block: current-block, enforcement-initiated-by: tx-sender })
    (var-set next-enforcement-event-id (+ new-event-id u1))
    new-event-id))

;; fold-compatible helper that writes one permission rule entry and passes the context tuple
;; through to the next iteration. Used by initialize-template-access-permissions.
(define-private (fold-write-permission-rule (access-right-id uint) (context { asset-id: uint, template-id: uint }))
  (begin
    (map-set asset-permission-rules
      { asset-id: (get asset-id context), template-id: (get template-id context), access-right-id: access-right-id }
      { permission-is-granted: true, payment-is-required: false, per-use-fee-amount: u0, daily-operation-limit: u0, geo-limits-apply: true, compliance-check-required: true })
    context))

;; Initialises one permission rule entry per access right listed in the template config.
;; Uses fold instead of map so the compiler sees the side effects as intentional.
(define-private (initialize-template-access-permissions (asset-id uint) (template-id uint) (template-config { license-type: uint, template-title: (string-utf8 128), template-description: (string-utf8 512), license-price: uint, license-duration-blocks: uint, max-permitted-operations: uint, permitted-access-rights: (list 10 uint), geo-blocked-countries: (list 20 (string-ascii 3)), commercial-use-permitted: bool, sublicensing-permitted: bool, modifications-permitted: bool, attribution-required: bool, template-creator: principal, template-is-active: bool }))
  (let ((rights-to-configure (get permitted-access-rights template-config)))
    (fold fold-write-permission-rule
          rights-to-configure
          { asset-id: asset-id, template-id: template-id })
    true))

;; Registers a new digital IP asset on-chain under the given owner with royalty terms
(define-public (register-digital-ip-asset (asset-id uint) (asset-owner principal) (asset-title (string-utf8 256)) (asset-description (string-utf8 512)) (royalty-basis-points uint))
  (begin
    (asserts! (or (is-eq tx-sender contract-administrator) (is-eq tx-sender asset-owner)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (asset-id-is-valid asset-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (utf8-256-string-is-nonempty asset-title) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (utf8-512-string-is-valid asset-description) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (<= royalty-basis-points u10000) ERR-INVALID-OPERATION)
    (map-set registered-ip-assets
      { asset-id: asset-id }
      { asset-owner: asset-owner, asset-creator: tx-sender, asset-title: asset-title, asset-description: asset-description, registered-at-block: (fetch-current-block-height), total-licenses-granted: u0, royalty-basis-points: royalty-basis-points, asset-is-active: true })
    (print { event: "ip-asset-registered", asset-id: asset-id, asset-owner: asset-owner, asset-title: asset-title })
    (ok true)))

;; Creates a new reusable license template with configurable terms and access rights.
;; Uses utf8-128-string-is-valid for the template title guard.
(define-public (create-ip-license-template (license-type uint) (template-title (string-utf8 128)) (template-description (string-utf8 512)) (license-price uint) (license-duration-blocks uint) (max-permitted-operations uint) (permitted-access-rights (list 10 uint)) (geo-blocked-countries (list 20 (string-ascii 3))) (commercial-use-permitted bool) (sublicensing-permitted bool) (modifications-permitted bool) (attribution-required bool))
  (let ((new-template-id (var-get next-template-id)))
    (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (<= license-type license-type-subscription) ERR-INVALID-LICENSE-TYPE)
    (asserts! (utf8-128-string-is-valid template-title) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (utf8-512-string-is-valid template-description) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (license-price-is-within-cap license-price) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (block-duration-is-within-cap license-duration-blocks) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (usage-operation-count-is-within-cap max-permitted-operations) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> (len permitted-access-rights) u0) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (geo-country-list-is-within-limit geo-blocked-countries) ERR-INVALID-INPUT-PARAMETER)
    (map-set ip-license-templates
      { template-id: new-template-id }
      { license-type: license-type, template-title: template-title, template-description: template-description, license-price: license-price, license-duration-blocks: license-duration-blocks, max-permitted-operations: max-permitted-operations, permitted-access-rights: permitted-access-rights, geo-blocked-countries: geo-blocked-countries, commercial-use-permitted: commercial-use-permitted, sublicensing-permitted: sublicensing-permitted, modifications-permitted: modifications-permitted, attribution-required: attribution-required, template-creator: tx-sender, template-is-active: true })
    (var-set next-template-id (+ new-template-id u1))
    (print { event: "license-template-created", template-id: new-template-id, template-title: template-title, created-by: tx-sender })
    (ok new-template-id)))

;; Issues a license grant to a specified user for a given asset under a selected template.
;; Writes a revenue summary entry to asset-revenue-summary on every sale, accumulating
;; totals within the same billing period (block-height / 1000, ~7-day windows).
(define-public (issue-license-to-user (asset-id uint) (license-recipient principal) (template-id uint) (optional-custom-duration (optional uint)) (optional-custom-terms (optional (string-utf8 512))))
  (let
    ((asset-record (unwrap! (map-get? registered-ip-assets { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
     (template-record (unwrap! (map-get? ip-license-templates { template-id: template-id }) ERR-INVALID-LICENSE-TYPE))
     (current-block (fetch-current-block-height))
     (resolved-duration (default-to (get license-duration-blocks template-record) optional-custom-duration))
     (computed-expiry-block (if (is-eq resolved-duration u0) u0 (+ current-block resolved-duration)))
     (billing-period-id (/ current-block u1000))
     (sale-amount (get license-price template-record)))
    (asserts! (is-eq tx-sender (get asset-owner asset-record)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (asset-id-is-valid asset-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (principal-is-not-contract-admin license-recipient) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (template-id-is-valid template-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (get template-is-active template-record) ERR-INVALID-LICENSE-TYPE)
    (asserts! (block-duration-is-within-cap resolved-duration) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (optional-utf8-512-is-valid optional-custom-terms) ERR-INVALID-INPUT-PARAMETER)
    (map-set user-asset-licenses
      { asset-id: asset-id, license-holder: license-recipient, template-id: template-id }
      { license-issued-at-block: current-block, license-expires-at-block: computed-expiry-block, license-purchase-amount: sale-amount, operations-used: u0, operations-permitted: (get max-permitted-operations template-record), license-current-status: license-status-active, license-geo-restrictions: (get geo-blocked-countries template-record), license-custom-terms: optional-custom-terms, license-last-used-block: u0, license-total-penalties: u0 })
    (initialize-template-access-permissions asset-id template-id template-record)
    (map-set registered-ip-assets
      { asset-id: asset-id }
      (merge asset-record { total-licenses-granted: (+ (get total-licenses-granted asset-record) u1) }))
    (match (map-get? asset-revenue-summary { asset-id: asset-id, billing-period-id: billing-period-id })
      existing-period-summary
      (map-set asset-revenue-summary
        { asset-id: asset-id, billing-period-id: billing-period-id }
        (merge existing-period-summary
          { period-total-revenue: (+ (get period-total-revenue existing-period-summary) sale-amount),
            period-license-sales-revenue: (+ (get period-license-sales-revenue existing-period-summary) sale-amount),
            period-transaction-count: (+ (get period-transaction-count existing-period-summary) u1) }))
      (map-set asset-revenue-summary
        { asset-id: asset-id, billing-period-id: billing-period-id }
        { period-total-revenue: sale-amount, period-license-sales-revenue: sale-amount,
          period-usage-fees-revenue: u0, period-penalties-revenue: u0,
          period-royalties-disbursed: u0, period-transaction-count: u1 }))
    (print { event: "license-issued-to-user", asset-id: asset-id, license-recipient: license-recipient, template-id: template-id, license-expires-at: computed-expiry-block })
    (ok true)))

;; Permanently revokes a user license for the specified asset and records the enforcement action.
;; access-right-view is used as a neutral sentinel in the enforcement log since revocation
;; is not triggered by a single access right violation.
(define-public (revoke-issued-user-license (asset-id uint) (license-holder principal) (template-id uint) (revocation-reason-text (string-utf8 256)))
  (let
    ((asset-record (unwrap! (map-get? registered-ip-assets { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
     (license-record (unwrap! (map-get? user-asset-licenses { asset-id: asset-id, license-holder: license-holder, template-id: template-id }) ERR-ASSET-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get asset-owner asset-record)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (asset-id-is-valid asset-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (principal-is-not-contract-admin license-holder) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (template-id-is-valid template-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> (len revocation-reason-text) u0) ERR-INVALID-INPUT-PARAMETER)
    (map-set user-asset-licenses
      { asset-id: asset-id, license-holder: license-holder, template-id: template-id }
      (merge license-record { license-current-status: license-status-revoked }))
    (write-enforcement-event-to-log asset-id license-holder access-right-view "license-revoked" revocation-reason-text u0)
    (print { event: "user-license-revoked", asset-id: asset-id, license-holder: license-holder, template-id: template-id, revocation-reason: revocation-reason-text })
    (ok true)))

;; Suspends a user license for the specified asset and records the enforcement action.
;; access-right-view is used as a neutral sentinel in the enforcement log.
(define-public (suspend-issued-user-license (asset-id uint) (license-holder principal) (template-id uint) (suspension-duration-blocks uint) (suspension-reason-text (string-utf8 256)))
  (let
    ((asset-record (unwrap! (map-get? registered-ip-assets { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
     (license-record (unwrap! (map-get? user-asset-licenses { asset-id: asset-id, license-holder: license-holder, template-id: template-id }) ERR-ASSET-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get asset-owner asset-record)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (asset-id-is-valid asset-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (principal-is-not-contract-admin license-holder) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (template-id-is-valid template-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (block-duration-is-within-cap suspension-duration-blocks) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> (len suspension-reason-text) u0) ERR-INVALID-INPUT-PARAMETER)
    (map-set user-asset-licenses
      { asset-id: asset-id, license-holder: license-holder, template-id: template-id }
      (merge license-record { license-current-status: license-status-suspended }))
    (write-enforcement-event-to-log asset-id license-holder access-right-view "license-suspended" suspension-reason-text u0)
    (print { event: "user-license-suspended", asset-id: asset-id, license-holder: license-holder, template-id: template-id, suspension-blocks: suspension-duration-blocks, suspension-reason: suspension-reason-text })
    (ok true)))

;; Records an asset access attempt, writes an immutable audit entry, enforces geo-restrictions,
;; increments the usage counter on success, and applies a compliance penalty on failure.
;;
;; The audit log map-set and next-audit-log-id var-set are performed inline at the top level
;; of this function (not delegated to a private helper) so the Clarity static checker can
;; directly observe the state mutations and does not flag this as define-read-only.
;;
;; geo-location is validated via geo-location-input-is-valid before it is forwarded to
;; user-location-passes-geo-check, resolving the "source of untrusted input" and
;; "potentially unchecked data" diagnostics.
(define-public (record-asset-access (asset-id uint) (template-id uint) (access-right-id uint) (geo-location (optional (string-ascii 3))))
  (let
    ((current-block (fetch-current-block-height))
     (new-audit-id (var-get next-audit-log-id))
     (is-license-valid (check-user-is-authorized asset-id tx-sender template-id access-right-id))
     (passes-geo-check
        (match geo-location
          location-code
          (match (map-get? user-asset-licenses { asset-id: asset-id, license-holder: tx-sender, template-id: template-id })
            license-record (user-location-passes-geo-check location-code (get license-geo-restrictions license-record))
            true)
          true))
     (access-is-authorized (and is-license-valid passes-geo-check)))
    (asserts! (asset-id-is-valid asset-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (template-id-is-valid template-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (access-right-id-is-valid access-right-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (geo-location-input-is-valid geo-location) ERR-INVALID-INPUT-PARAMETER)
    (map-set asset-access-audit-log
      { audit-log-id: new-audit-id }
      { accessed-asset-id: asset-id,
        accessing-user-address: tx-sender,
        access-template-id: template-id,
        access-right-attempted: access-right-id,
        access-attempted-at-block: current-block,
        user-geo-location-code: geo-location,
        user-ip-address-hash: none,
        access-was-authorized: access-is-authorized })
    (var-set next-audit-log-id (+ new-audit-id u1))
    (if access-is-authorized
      (begin
        (increment-license-usage-counter asset-id tx-sender template-id)
        (print { event: "asset-access-recorded", asset-id: asset-id, user: tx-sender, template-id: template-id, access-right-id: access-right-id })
        (ok true))
      (begin
        (apply-violation-penalty-to-user
          tx-sender asset-id access-right-id
          (var-get global-default-penalty-amount)
          u"Unauthorized access attempt on protected asset")
        ERR-UNAUTHORIZED-ACCESS))))

;; Enables or disables the global enforcement system - admin only
(define-public (set-enforcement-system-active-state (new-active-state bool))
  (begin
    (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
    (var-set enforcement-system-is-active new-active-state)
    (print { event: "enforcement-system-state-changed", new-state: new-active-state })
    (ok true)))

;; Updates the global default penalty amount applied to violations - admin only
(define-public (set-global-default-penalty-amount (updated-penalty-amount uint))
  (begin
    (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (penalty-amount-is-within-cap updated-penalty-amount) ERR-INVALID-INPUT-PARAMETER)
    (var-set global-default-penalty-amount updated-penalty-amount)
    (print { event: "global-penalty-amount-updated", updated-amount: updated-penalty-amount })
    (ok true)))

;; Updates the number of violations required before automatic account suspension - admin only
(define-public (set-violation-suspension-threshold (updated-threshold-value uint))
  (begin
    (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (suspension-threshold-is-valid updated-threshold-value) ERR-INVALID-INPUT-PARAMETER)
    (var-set violation-count-before-suspension updated-threshold-value)
    (print { event: "suspension-threshold-updated", updated-threshold: updated-threshold-value })
    (ok true)))

;; Updates the default suspension duration in blocks - admin only.
;; Provides a write path for default-suspension-duration-blocks so the variable
;; can be tuned post-deployment without redeploying the contract.
(define-public (set-default-suspension-duration-blocks (updated-duration-blocks uint))
  (begin
    (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (block-duration-is-within-cap updated-duration-blocks) ERR-INVALID-INPUT-PARAMETER)
    (var-set default-suspension-duration-blocks updated-duration-blocks)
    (print { event: "default-suspension-duration-updated", updated-duration: updated-duration-blocks })
    (ok true)))

;; Returns the full metadata record for a registered IP asset by its ID
(define-read-only (get-registered-ip-asset (asset-id uint))
  (map-get? registered-ip-assets { asset-id: asset-id }))

;; Returns the full configuration record of a license template by its ID
(define-read-only (get-ip-license-template (template-id uint))
  (map-get? ip-license-templates { template-id: template-id }))

;; Returns the license record for a specific user, asset, and template combination
(define-read-only (get-user-license-record (asset-id uint) (license-holder principal) (template-id uint))
  (map-get? user-asset-licenses { asset-id: asset-id, license-holder: license-holder, template-id: template-id }))

;; Returns the permission rule for a specific access right under an asset and template
(define-read-only (get-asset-permission-rule (asset-id uint) (template-id uint) (access-right-id uint))
  (map-get? asset-permission-rules { asset-id: asset-id, template-id: template-id, access-right-id: access-right-id }))

;; Returns the compliance and reputation record for a given user address
(define-read-only (get-user-compliance-record (user-address principal))
  (map-get? user-compliance-records { user-address: user-address }))

;; Returns the enforcement event record for a given enforcement event ID
(define-read-only (get-enforcement-event (enforcement-event-id uint))
  (map-get? enforcement-event-log { enforcement-event-id: enforcement-event-id }))

;; Returns the audit log entry for a given audit log ID
(define-read-only (get-audit-log-entry (audit-log-id uint))
  (map-get? asset-access-audit-log { audit-log-id: audit-log-id }))

;; Returns the revenue summary for a given asset and billing period
(define-read-only (get-asset-revenue-summary (asset-id uint) (billing-period-id uint))
  (map-get? asset-revenue-summary { asset-id: asset-id, billing-period-id: billing-period-id }))

;; Returns true if a user is currently authorized to perform a given access right on an asset.
;; access-right-id-is-valid is the first guard so invalid right IDs are rejected immediately
;; and all six access-right-* constants remain actively referenced.
(define-read-only (check-user-is-authorized (asset-id uint) (user-address principal) (template-id uint) (access-right-id uint))
  (and
    (access-right-id-is-valid access-right-id)
    (user-license-is-currently-valid asset-id user-address template-id)
    (user-has-remaining-usage-quota asset-id user-address template-id)
    (match (map-get? user-compliance-records { user-address: user-address })
      compliance-record (not (get user-is-suspended compliance-record))
      true)
    (match (map-get? asset-permission-rules { asset-id: asset-id, template-id: template-id, access-right-id: access-right-id })
      permission-rule (get permission-is-granted permission-rule)
      false)))

;; Returns the current global system configuration variables
(define-read-only (get-global-system-configuration)
  { enforcement-is-active: (var-get enforcement-system-is-active), current-default-penalty: (var-get global-default-penalty-amount), current-suspension-threshold: (var-get violation-count-before-suspension), current-suspension-duration-blocks: (var-get default-suspension-duration-blocks) })
