;; tapex-holdings-register


;; Contract deployer principal
(define-constant CONTRACT_DEPLOYER tx-sender)

;; Global entry counter
(define-data-var entry-sequence-id uint u0)

;; Core data registry mapping
(define-map asset-record-store
  { entry-id: uint }
  {
    asset-label: (string-ascii 64),
    owner-address: principal,
    mass-value: uint,
    created-at-block: uint,
    source-location: (string-ascii 32),
    spec-details: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

;; Error codes for registry operations
(define-constant ERR_ENTRY_NOT_FOUND (err u401))
(define-constant ERR_ENTRY_EXISTS (err u402)) 
(define-constant ERR_INVALID_ID (err u403))
(define-constant ERR_WEIGHT_INVALID (err u404))
(define-constant ERR_NOT_AUTHORIZED (err u405))
(define-constant ERR_INVALID_LOCATION (err u406))
(define-constant ERR_FORBIDDEN_OP (err u407))
(define-constant ERR_NO_ACCESS (err u408))
(define-constant ERR_BAD_CREDENTIALS (err u409))
(define-constant ERR_BAD_PRINCIPAL (err u410))
(define-constant ERR_ALREADY_MONITORED (err u411))
(define-constant ERR_NOT_MONITORED (err u412))

;; Owner monitoring preferences mapping
(define-map owner-watch-list
  { owner-address: principal, entry-id: uint }
  {
    watch-start: uint,
    watch-updated: uint
  }
)

;; Access control mapping
(define-map permission-ledger
  { entry-id: uint, user-address: principal }
  { 
    is-permitted: bool,
    granted-by: principal,
    granted-at-block: uint
  }
)

;; Permission check
(define-private (has-permission? (entry-id uint) (user-address principal))
  (match (map-get? permission-ledger { entry-id: entry-id, user-address: user-address })
    perm-record (get is-permitted perm-record)
    false
  )
)

;; Monitoring status check
(define-private (is-being-monitored? (entry-id uint) (owner-address principal))
  (is-some (map-get? owner-watch-list { owner-address: owner-address, entry-id: entry-id }))
)

;; Single tag validation
(define-private (is-tag-valid (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)


;; Check if entry exists
(define-private (entry-is-registered? (entry-id uint))
  (is-some (map-get? asset-record-store { entry-id: entry-id }))
)

;; Validate ownership
(define-private (is-entry-owner? (entry-id uint) (user-address principal))
  (match (map-get? asset-record-store { entry-id: entry-id })
    record (is-eq (get owner-address record) user-address)
    false
  )
)

;; Principal validation check
(define-private (is-valid-principal? (user-address principal))
  (not (is-eq user-address 'ST000000000000000000002AMW42H))
)

;; Full tag list validation
(define-private (are-tags-valid (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter is-tag-valid tag-collection)) (len tag-collection))
  )
)

;; Update entry details
(define-public (update-entry-details (entry-id uint) (new-label (string-ascii 64)) (new-mass uint) 
                                     (new-location (string-ascii 32)) (new-specs (string-ascii 128)) 
                                     (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (record (unwrap! (map-get? asset-record-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-is-registered? entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get owner-address record) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len new-label) u0) ERR_INVALID_ID)
    (asserts! (< (len new-label) u65) ERR_INVALID_ID)
    (asserts! (> new-mass u0) ERR_WEIGHT_INVALID)
    (asserts! (< new-mass u1000000000) ERR_WEIGHT_INVALID)
    (asserts! (> (len new-location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len new-location) u33) ERR_INVALID_LOCATION)
    (asserts! (> (len new-specs) u0) ERR_INVALID_ID)
    (asserts! (< (len new-specs) u129) ERR_INVALID_ID)
    (asserts! (are-tags-valid new-tags) ERR_INVALID_ID)

    (map-set asset-record-store
      { entry-id: entry-id }
      (merge record { 
        asset-label: new-label, 
        mass-value: new-mass, 
        source-location: new-location, 
        spec-details: new-specs, 
        tag-list: new-tags 
      })
    )
    (ok true)
  )
)

;; Remove entry from registry
(define-public (remove-registry-entry (entry-id uint))
  (let
    (
      (record (unwrap! (map-get? asset-record-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-is-registered? entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get owner-address record) tx-sender) ERR_NOT_AUTHORIZED)

    (map-delete asset-record-store { entry-id: entry-id })
    (ok true)
  )
)

;; Advanced authentication with hash verification
(define-public (authenticate-advanced-operation (entry-id uint) (auth-code uint) (operation-type (string-ascii 32)))
  (let
    (
      (record (unwrap! (map-get? asset-record-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
      (perm (unwrap! (map-get? permission-ledger { entry-id: entry-id, user-address: tx-sender }) ERR_NO_ACCESS))
      (hash-value (+ entry-id block-height (get mass-value record)))
    )
    (asserts! (entry-is-registered? entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (has-permission? entry-id tx-sender) ERR_NO_ACCESS)
    (asserts! (> (len operation-type) u0) ERR_INVALID_ID)
    (asserts! (< (len operation-type) u33) ERR_INVALID_ID)
    (asserts! (> auth-code u0) ERR_BAD_CREDENTIALS)

    (asserts! (is-eq (mod hash-value u1000) (mod auth-code u1000)) ERR_BAD_CREDENTIALS)

    (map-set permission-ledger
      { entry-id: entry-id, user-address: tx-sender }
      (merge perm { granted-at-block: block-height })
    )

    (ok hash-value)
  )
)

;; Create audit trail record
(define-public (create-audit-record (entry-id uint) (audit-type (string-ascii 32)) (audit-notes (string-ascii 96)))
  (let
    (
      (record (unwrap! (map-get? asset-record-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-is-registered? entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (has-permission? entry-id tx-sender) ERR_NO_ACCESS)
    (asserts! (> (len audit-type) u0) ERR_INVALID_ID)
    (asserts! (< (len audit-type) u33) ERR_INVALID_ID)
    (asserts! (> (len audit-notes) u0) ERR_INVALID_ID)
    (asserts! (< (len audit-notes) u97) ERR_INVALID_ID)

    (map-set permission-ledger
      { entry-id: entry-id, user-address: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (ok block-height)
  )
)

;; Validate entry data integrity
(define-public (validate-entry-integrity (entry-id uint))
  (let
    (
      (record (unwrap! (map-get? asset-record-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
      (owner-perm (map-get? permission-ledger { entry-id: entry-id, user-address: (get owner-address record) }))
    )
    (asserts! (entry-is-registered? entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner? entry-id tx-sender) ERR_NOT_AUTHORIZED)

    (asserts! (is-some owner-perm) ERR_NO_ACCESS)
    (asserts! (and (> (len (get asset-label record)) u0) (< (len (get asset-label record)) u65)) ERR_INVALID_ID)
    (asserts! (and (> (get mass-value record) u0) (< (get mass-value record) u1000000000)) ERR_WEIGHT_INVALID)
    (asserts! (and (> (len (get source-location record)) u0) (< (len (get source-location record)) u33)) ERR_INVALID_LOCATION)
    (asserts! (and (> (len (get spec-details record)) u0) (< (len (get spec-details record)) u129)) ERR_INVALID_ID)
    (asserts! (are-tags-valid (get tag-list record)) ERR_INVALID_ID)

    (ok true)
  )
)

;; Emergency ownership override by deployer
(define-public (emergency-ownership-override (entry-id uint) (new-owner principal) (justification (string-ascii 64)))
  (let
    (
      (record (unwrap! (map-get? asset-record-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender CONTRACT_DEPLOYER) ERR_NOT_AUTHORIZED)
    (asserts! (entry-is-registered? entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-valid-principal? new-owner) ERR_BAD_PRINCIPAL)
    (asserts! (> (len justification) u0) ERR_INVALID_ID)
    (asserts! (< (len justification) u65) ERR_INVALID_ID)
    (asserts! (not (is-eq new-owner (get owner-address record))) ERR_BAD_CREDENTIALS)

    (map-set asset-record-store
      { entry-id: entry-id }
      (merge record { owner-address: new-owner })
    )

    (map-set permission-ledger
      { entry-id: entry-id, user-address: new-owner }
      {
        is-permitted: true,
        granted-by: CONTRACT_DEPLOYER,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Revoke all permissions for entry
(define-public (revoke-all-permissions (entry-id uint))
  (let
    (
      (record (unwrap! (map-get? asset-record-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-is-registered? entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner? entry-id tx-sender) ERR_NOT_AUTHORIZED)

    (map-set permission-ledger
      { entry-id: entry-id, user-address: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)


;; Create new registry entry
(define-public (create-registry-entry (asset-label (string-ascii 64)) (mass-value uint) (source-location (string-ascii 32)) 
                                      (spec-details (string-ascii 128)) (tag-list (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get entry-sequence-id) u1))
    )
    (asserts! (> (len asset-label) u0) ERR_INVALID_ID)
    (asserts! (< (len asset-label) u65) ERR_INVALID_ID)
    (asserts! (> mass-value u0) ERR_WEIGHT_INVALID)
    (asserts! (< mass-value u1000000000) ERR_WEIGHT_INVALID)
    (asserts! (> (len source-location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len source-location) u33) ERR_INVALID_LOCATION)
    (asserts! (> (len spec-details) u0) ERR_INVALID_ID)
    (asserts! (< (len spec-details) u129) ERR_INVALID_ID)
    (asserts! (are-tags-valid tag-list) ERR_INVALID_ID)

    (map-insert asset-record-store
      { entry-id: next-id }
      {
        asset-label: asset-label,
        owner-address: tx-sender,
        mass-value: mass-value,
        created-at-block: block-height,
        source-location: source-location,
        spec-details: spec-details,
        tag-list: tag-list
      }
    )

    (map-insert permission-ledger
      { entry-id: next-id, user-address: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (var-set entry-sequence-id next-id)
    (ok next-id)
  )
)

;; Enable monitoring for entry
(define-public (enable-entry-monitoring (entry-id uint))
  (let
    (
      (record (unwrap! (map-get? asset-record-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-is-registered? entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (has-permission? entry-id tx-sender) ERR_NO_ACCESS)
    (asserts! (not (is-being-monitored? entry-id tx-sender)) ERR_ALREADY_MONITORED)

    (map-insert owner-watch-list
      { owner-address: tx-sender, entry-id: entry-id }
      {
        watch-start: block-height,
        watch-updated: block-height
      }
    )
    (ok true)
  )
)

;; Disable monitoring for entry
(define-public (disable-entry-monitoring (entry-id uint))
  (let
    (
      (record (unwrap! (map-get? asset-record-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-is-registered? entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-being-monitored? entry-id tx-sender) ERR_NOT_MONITORED)

    (map-delete owner-watch-list { owner-address: tx-sender, entry-id: entry-id })
    (ok true)
  )
)

;; Get monitoring status
(define-read-only (get-monitoring-status (entry-id uint))
  (ok (is-being-monitored? entry-id tx-sender))
)

;; Grant access permission
(define-public (grant-entry-access (entry-id uint) (user-address principal))
  (let
    (
      (record (unwrap! (map-get? asset-record-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-is-registered? entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner? entry-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq user-address tx-sender)) ERR_BAD_CREDENTIALS)

    (map-set permission-ledger
      { entry-id: entry-id, user-address: user-address }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Revoke access permission
(define-public (revoke-entry-access (entry-id uint) (user-address principal))
  (let
    (
      (record (unwrap! (map-get? asset-record-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
      (perm (unwrap! (map-get? permission-ledger { entry-id: entry-id, user-address: user-address }) ERR_NOT_AUTHORIZED))
    )
    (asserts! (entry-is-registered? entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner? entry-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq user-address tx-sender)) ERR_BAD_CREDENTIALS)

    (map-delete permission-ledger { entry-id: entry-id, user-address: user-address })
    (if (is-being-monitored? entry-id user-address)
      (map-delete owner-watch-list { owner-address: user-address, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; Check access status
(define-read-only (check-access-status (entry-id uint) (user-address principal))
  (ok (has-permission? entry-id user-address))
)

;; Transfer ownership
(define-public (transfer-entry-ownership (entry-id uint) (new-owner principal))
  (let
    (
      (record (unwrap! (map-get? asset-record-store { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-is-registered? entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner? entry-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_BAD_CREDENTIALS)
    (asserts! (is-valid-principal? new-owner) ERR_BAD_PRINCIPAL)

    (map-set asset-record-store
      { entry-id: entry-id }
      (merge record { owner-address: new-owner })
    )

    (map-set permission-ledger
      { entry-id: entry-id, user-address: new-owner }
      {
        is-permitted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)



