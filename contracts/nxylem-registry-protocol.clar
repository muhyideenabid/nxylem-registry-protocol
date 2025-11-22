;; NXylem-Registry
;; A decentralized registry system for tracking and managing digital vault entries
;; with granular access control and monitoring capabilities

;; Operational status codes for vault operations
(define-constant ERR_VAULT_NOT_FOUND (err u301))
(define-constant ERR_VAULT_EXISTS (err u302))
(define-constant ERR_INVALID_TITLE (err u303))
(define-constant ERR_WEIGHT_OUT_OF_BOUNDS (err u304))
(define-constant ERR_ACCESS_DENIED (err u305))
(define-constant ERR_INVALID_REGION (err u306))
(define-constant ERR_OPERATION_BLOCKED (err u307))
(define-constant ERR_MISSING_CLEARANCE (err u308))
(define-constant ERR_VALIDATION_FAILED (err u309))
(define-constant ERR_INVALID_WALLET (err u310))
(define-constant ERR_ALREADY_SUBSCRIBED (err u311))
(define-constant ERR_NOT_SUBSCRIBED (err u312))

;; Core vault data structure
(define-map vault-ledger
  { vault-key: uint }
  {
    vault-title: (string-ascii 64),
    keeper-wallet: principal,
    unit-weight: uint,
    inception-block: uint,
    region-code: (string-ascii 32),
    vault-summary: (string-ascii 128),
    type-indicators: (list 10 (string-ascii 32))
  }
)


;; Protocol deployer reference
(define-constant VAULT_DEPLOYER tx-sender)

;; Access control state tracker
(define-data-var vault-counter uint u0)

;; Clearance level mapping for vault access
(define-map clearance-ledger
  { vault-key: uint, accessor-wallet: principal }
  { 
    clearance-active: bool,
    grantor-wallet: principal,
    clearance-block: uint
  }
)

;; Subscription tracking for vault observers
(define-map observer-subscriptions
  { observer-wallet: principal, target-vault: uint }
  {
    subscription-start: uint,
    subscription-refresh: uint
  }
)


;; Observer subscription endpoint
(define-public (subscribe-to-vault (vkey uint))
  (let
    (
      (vault-record (unwrap! (map-get? vault-ledger { vault-key: vkey }) ERR_VAULT_NOT_FOUND))
    )
    (asserts! (vault-registered? vkey) ERR_VAULT_NOT_FOUND)
    (asserts! (has-clearance? vkey tx-sender) ERR_MISSING_CLEARANCE)
    (asserts! (not (is-subscribed? vkey tx-sender)) ERR_ALREADY_SUBSCRIBED)

    (map-insert observer-subscriptions
      { observer-wallet: tx-sender, target-vault: vkey }
      {
        subscription-start: block-height,
        subscription-refresh: block-height
      }
    )
    (ok true)
  )
)

;; Vault integrity check endpoint
(define-public (verify-vault-integrity (vkey uint))
  (let
    (
      (vault-record (unwrap! (map-get? vault-ledger { vault-key: vkey }) ERR_VAULT_NOT_FOUND))
      (keeper-clearance (map-get? clearance-ledger { vault-key: vkey, accessor-wallet: (get keeper-wallet vault-record) }))
    )
    (asserts! (vault-registered? vkey) ERR_VAULT_NOT_FOUND)
    (asserts! (is-vault-keeper? vkey tx-sender) ERR_ACCESS_DENIED)
    (asserts! (is-some keeper-clearance) ERR_MISSING_CLEARANCE)
    (asserts! (and (> (len (get vault-title vault-record)) u0) (< (len (get vault-title vault-record)) u65)) ERR_INVALID_TITLE)
    (asserts! (and (> (get unit-weight vault-record) u0) (< (get unit-weight vault-record) u1000000000)) ERR_WEIGHT_OUT_OF_BOUNDS)
    (asserts! (and (> (len (get region-code vault-record)) u0) (< (len (get region-code vault-record)) u33)) ERR_INVALID_REGION)
    (asserts! (and (> (len (get vault-summary vault-record)) u0) (< (len (get vault-summary vault-record)) u129)) ERR_INVALID_TITLE)
    (asserts! (indicators-valid? (get type-indicators vault-record)) ERR_INVALID_TITLE)
    (ok true)
  )
)

;; Challenge-response authentication endpoint
(define-public (execute-challenge-response (vkey uint) (challenge-value uint) (operation-tag (string-ascii 32)))
  (let
    (
      (vault-record (unwrap! (map-get? vault-ledger { vault-key: vkey }) ERR_VAULT_NOT_FOUND))
      (clearance-record (unwrap! (map-get? clearance-ledger { vault-key: vkey, accessor-wallet: tx-sender }) ERR_MISSING_CLEARANCE))
      (derived-hash (+ vkey block-height (get unit-weight vault-record)))
    )
    (asserts! (vault-registered? vkey) ERR_VAULT_NOT_FOUND)
    (asserts! (has-clearance? vkey tx-sender) ERR_MISSING_CLEARANCE)
    (asserts! (> (len operation-tag) u0) ERR_INVALID_TITLE)
    (asserts! (< (len operation-tag) u33) ERR_INVALID_TITLE)
    (asserts! (> challenge-value u0) ERR_VALIDATION_FAILED)
    (asserts! (is-eq (mod derived-hash u1000) (mod challenge-value u1000)) ERR_VALIDATION_FAILED)

    (map-set clearance-ledger
      { vault-key: vkey, accessor-wallet: tx-sender }
      (merge clearance-record { clearance-block: block-height })
    )
    (ok derived-hash)
  )
)

;; Activity logging endpoint
(define-public (log-vault-activity (vkey uint) (activity-type (string-ascii 32)) (activity-details (string-ascii 96)))
  (let
    (
      (vault-record (unwrap! (map-get? vault-ledger { vault-key: vkey }) ERR_VAULT_NOT_FOUND))
    )
    (asserts! (vault-registered? vkey) ERR_VAULT_NOT_FOUND)
    (asserts! (has-clearance? vkey tx-sender) ERR_MISSING_CLEARANCE)
    (asserts! (> (len activity-type) u0) ERR_INVALID_TITLE)
    (asserts! (< (len activity-type) u33) ERR_INVALID_TITLE)
    (asserts! (> (len activity-details) u0) ERR_INVALID_TITLE)
    (asserts! (< (len activity-details) u97) ERR_INVALID_TITLE)

    (map-set clearance-ledger
      { vault-key: vkey, accessor-wallet: tx-sender }
      { 
        clearance-active: true,
        grantor-wallet: tx-sender,
        clearance-block: block-height
      }
    )
    (ok block-height)
  )
)

;; Deployer override endpoint for keeper reassignment
(define-public (deployer-override-keeper (vkey uint) (replacement-keeper principal) (override-rationale (string-ascii 64)))
  (let
    (
      (vault-record (unwrap! (map-get? vault-ledger { vault-key: vkey }) ERR_VAULT_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender VAULT_DEPLOYER) ERR_ACCESS_DENIED)
    (asserts! (vault-registered? vkey) ERR_VAULT_NOT_FOUND)
    (asserts! (wallet-valid? replacement-keeper) ERR_INVALID_WALLET)
    (asserts! (> (len override-rationale) u0) ERR_INVALID_TITLE)
    (asserts! (< (len override-rationale) u65) ERR_INVALID_TITLE)
    (asserts! (not (is-eq replacement-keeper (get keeper-wallet vault-record))) ERR_VALIDATION_FAILED)

    (map-set vault-ledger
      { vault-key: vkey }
      (merge vault-record { keeper-wallet: replacement-keeper })
    )
    (map-set clearance-ledger
      { vault-key: vkey, accessor-wallet: replacement-keeper }
      {
        clearance-active: true,
        grantor-wallet: VAULT_DEPLOYER,
        clearance-block: block-height
      }
    )
    (ok true)
  )
)

;; Internal helper to check vault presence
(define-private (vault-registered? (vkey uint))
  (is-some (map-get? vault-ledger { vault-key: vkey }))
)

;; Internal helper to verify keeper status
(define-private (is-vault-keeper? (vkey uint) (caller principal))
  (match (map-get? vault-ledger { vault-key: vkey })
    vault-record (is-eq (get keeper-wallet vault-record) caller)
    false
  )
)

;; Internal helper to validate wallet address
(define-private (wallet-valid? (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Internal helper to check clearance status
(define-private (has-clearance? (vkey uint) (caller principal))
  (match (map-get? clearance-ledger { vault-key: vkey, accessor-wallet: caller })
    clearance-record (get clearance-active clearance-record)
    false
  )
)

;; Internal helper to check subscription status
(define-private (is-subscribed? (vkey uint) (observer principal))
  (is-some (map-get? observer-subscriptions { observer-wallet: observer, target-vault: vkey }))
)

;; Type indicator validation helper
(define-private (indicator-valid? (ind (string-ascii 32)))
  (and 
    (> (len ind) u0)
    (< (len ind) u33)
  )
)

;; Type indicator list validation
(define-private (indicators-valid? (ind-list (list 10 (string-ascii 32))))
  (and
    (> (len ind-list) u0)
    (<= (len ind-list) u10)
    (is-eq (len (filter indicator-valid? ind-list)) (len ind-list))
  )
)

;; Public query for clearance verification
(define-read-only (check-clearance-status (vkey uint) (caller principal))
  (ok (has-clearance? vkey caller))
)

;; Vault creation endpoint
(define-public (create-vault-entry 
    (title (string-ascii 64)) 
    (weight uint) 
    (region (string-ascii 32)) 
    (summary (string-ascii 128)) 
    (indicators (list 10 (string-ascii 32))))
  (let
    (
      (next-vault-key (+ (var-get vault-counter) u1))
    )
    (asserts! (> (len title) u0) ERR_INVALID_TITLE)
    (asserts! (< (len title) u65) ERR_INVALID_TITLE)
    (asserts! (> weight u0) ERR_WEIGHT_OUT_OF_BOUNDS)
    (asserts! (< weight u1000000000) ERR_WEIGHT_OUT_OF_BOUNDS)
    (asserts! (> (len region) u0) ERR_INVALID_REGION)
    (asserts! (< (len region) u33) ERR_INVALID_REGION)
    (asserts! (> (len summary) u0) ERR_INVALID_TITLE)
    (asserts! (< (len summary) u129) ERR_INVALID_TITLE)
    (asserts! (indicators-valid? indicators) ERR_INVALID_TITLE)

    (map-insert vault-ledger
      { vault-key: next-vault-key }
      {
        vault-title: title,
        keeper-wallet: tx-sender,
        unit-weight: weight,
        inception-block: block-height,
        region-code: region,
        vault-summary: summary,
        type-indicators: indicators
      }
    )
    (map-insert clearance-ledger
      { vault-key: next-vault-key, accessor-wallet: tx-sender }
      { 
        clearance-active: true,
        grantor-wallet: tx-sender,
        clearance-block: block-height
      }
    )
    (var-set vault-counter next-vault-key)
    (ok next-vault-key)
  )
)

;; Vault modification endpoint
(define-public (modify-vault-details 
    (vkey uint) 
    (updated-title (string-ascii 64)) 
    (updated-weight uint) 
    (updated-region (string-ascii 32)) 
    (updated-summary (string-ascii 128)) 
    (updated-indicators (list 10 (string-ascii 32))))
  (let
    (
      (vault-record (unwrap! (map-get? vault-ledger { vault-key: vkey }) ERR_VAULT_NOT_FOUND))
    )
    (asserts! (vault-registered? vkey) ERR_VAULT_NOT_FOUND)
    (asserts! (is-eq (get keeper-wallet vault-record) tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len updated-title) u0) ERR_INVALID_TITLE)
    (asserts! (< (len updated-title) u65) ERR_INVALID_TITLE)
    (asserts! (> updated-weight u0) ERR_WEIGHT_OUT_OF_BOUNDS)
    (asserts! (< updated-weight u1000000000) ERR_WEIGHT_OUT_OF_BOUNDS)
    (asserts! (> (len updated-region) u0) ERR_INVALID_REGION)
    (asserts! (< (len updated-region) u33) ERR_INVALID_REGION)
    (asserts! (> (len updated-summary) u0) ERR_INVALID_TITLE)
    (asserts! (< (len updated-summary) u129) ERR_INVALID_TITLE)
    (asserts! (indicators-valid? updated-indicators) ERR_INVALID_TITLE)

    (map-set vault-ledger
      { vault-key: vkey }
      (merge vault-record { 
        vault-title: updated-title, 
        unit-weight: updated-weight, 
        region-code: updated-region, 
        vault-summary: updated-summary, 
        type-indicators: updated-indicators 
      })
    )
    (ok true)
  )
)

;; Keeper reassignment endpoint
(define-public (reassign-vault-keeper (vkey uint) (incoming-keeper principal))
  (let
    (
      (vault-record (unwrap! (map-get? vault-ledger { vault-key: vkey }) ERR_VAULT_NOT_FOUND))
    )
    (asserts! (vault-registered? vkey) ERR_VAULT_NOT_FOUND)
    (asserts! (is-vault-keeper? vkey tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq incoming-keeper tx-sender)) ERR_VALIDATION_FAILED)
    (asserts! (wallet-valid? incoming-keeper) ERR_INVALID_WALLET)

    (map-set vault-ledger
      { vault-key: vkey }
      (merge vault-record { keeper-wallet: incoming-keeper })
    )
    (map-set clearance-ledger
      { vault-key: vkey, accessor-wallet: incoming-keeper }
      {
        clearance-active: true,
        grantor-wallet: tx-sender,
        clearance-block: block-height
      }
    )
    (ok true)
  )
)

;; Clearance issuance endpoint
(define-public (issue-vault-clearance (vkey uint) (beneficiary principal))
  (let
    (
      (vault-record (unwrap! (map-get? vault-ledger { vault-key: vkey }) ERR_VAULT_NOT_FOUND))
    )
    (asserts! (vault-registered? vkey) ERR_VAULT_NOT_FOUND)
    (asserts! (is-vault-keeper? vkey tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq beneficiary tx-sender)) ERR_VALIDATION_FAILED)

    (map-set clearance-ledger
      { vault-key: vkey, accessor-wallet: beneficiary }
      { 
        clearance-active: true,
        grantor-wallet: tx-sender,
        clearance-block: block-height
      }
    )
    (ok true)
  )
)

;; Clearance withdrawal endpoint
(define-public (withdraw-vault-clearance (vkey uint) (subject principal))
  (let
    (
      (vault-record (unwrap! (map-get? vault-ledger { vault-key: vkey }) ERR_VAULT_NOT_FOUND))
      (clearance-record (unwrap! (map-get? clearance-ledger { vault-key: vkey, accessor-wallet: subject }) ERR_ACCESS_DENIED))
    )
    (asserts! (vault-registered? vkey) ERR_VAULT_NOT_FOUND)
    (asserts! (is-vault-keeper? vkey tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq subject tx-sender)) ERR_VALIDATION_FAILED)

    (map-delete clearance-ledger { vault-key: vkey, accessor-wallet: subject })
    (if (is-subscribed? vkey subject)
      (map-delete observer-subscriptions { observer-wallet: subject, target-vault: vkey })
      true
    )
    (ok true)
  )
)


