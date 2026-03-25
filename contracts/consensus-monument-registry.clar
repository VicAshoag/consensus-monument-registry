;; consensus-driven-monument
;; Maintains persistent digital asset records with multi-tier authorization framework

;; Operational response indicators
(define-constant ERR_UNAUTHORIZED_ACCESS (err u400))
(define-constant ERR_ENTITY_NOT_FOUND (err u401))
(define-constant ERR_DUPLICATE_ENTRY (err u402))
(define-constant ERR_INVALID_PARAMETERS (err u403))
(define-constant ERR_VALIDATION_FAILED (err u404))
(define-constant ERR_OPERATION_DENIED (err u405))
(define-constant ERR_IDENTITY_MISMATCH (err u406))
(define-constant ERR_CATEGORY_INVALID (err u407))
(define-constant ERR_INSUFFICIENT_RIGHTS (err u408))

;; Protocol administrator identifier
(define-constant protocol-administrator tx-sender)

;; Sequential counter for entity registration
(define-data-var entity-counter uint u0)

;; Primary registry for digital asset metadata
(define-map digital-asset-registry
  { entity-id: uint }
  {
    asset-name: (string-ascii 64),
    controller-address: principal,
    data-volume: uint,
    registration-block: uint,
    asset-details: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for entity permissions
(define-map access-control-ledger
  { entity-id: uint, accessor-address: principal }
  { permission-granted: bool }
)

;; Time-bound authorization records
(define-map time-restricted-access
  { entity-id: uint, accessor-address: principal }
  {
    permission-granted: bool,
    valid-until-block: uint,
    access-level: uint
  }
)

;; Proposal tracking for consensus operations
(define-map governance-proposals
  { proposal-id: uint }
  {
    subject-entity: uint,
    proposer-address: principal,
    action-type: (string-ascii 32),
    target-address: (optional principal),
    required-approvals: uint,
    current-approvals: uint,
    deadline-block: uint,
    is-executed: bool
  }
)

;; Vote registration for proposals
(define-map approval-records
  { proposal-id: uint, voter-address: principal }
  { has-approved: bool }
)

;; Global proposal identifier sequence
(define-data-var proposal-counter uint u0)

;; Integrity verification checkpoints
(define-map integrity-checkpoints
  { entity-id: uint, checkpoint-number: uint }
  {
    hash-value: (buff 32),
    verifier-address: principal,
    verification-block: uint,
    checkpoint-status: (string-ascii 16)
  }
)

;; Checkpoint enumeration per entity
(define-map checkpoint-tracker
  { entity-id: uint }
  { total-checkpoints: uint }
)

;; Access pattern monitoring data
(define-map activity-monitoring
  { entity-id: uint, accessor-address: principal }
  {
    total-accesses: uint,
    first-access-block: uint,
    latest-access-block: uint,
    consecutive-accesses: uint,
    max-burst-rate: uint
  }
)

;; Principal restriction tracking
(define-map access-restrictions
  { restricted-address: principal }
  {
    is-restricted: bool,
    restriction-reason: (string-ascii 64),
    restriction-block: uint
  }
)

;; Audit trail for entity operations
(define-map operation-audit-trail
  { entity-id: uint, sequence-number: uint }
  {
    operator-address: principal,
    action-description: (string-ascii 32),
    block-number: uint,
    additional-context: (string-ascii 64)
  }
)

;; Operation count per entity
(define-map operation-counter
  { entity-id: uint }
  { total-operations: uint }
)

;; Validates individual classification tag format
(define-private (validate-single-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Verifies complete tag collection integrity
(define-private (validate-tag-collection (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter validate-single-tag tag-list)) (len tag-list))
  )
)

;; Confirms entity existence in registry
(define-private (check-entity-exists (entity-id uint))
  (is-some (map-get? digital-asset-registry { entity-id: entity-id }))
)

;; Verifies controller authority over entity
(define-private (verify-controller (entity-id uint) (controller-address principal))
  (match (map-get? digital-asset-registry { entity-id: entity-id })
    entity-data (is-eq (get controller-address entity-data) controller-address)
    false
  )
)

;; Retrieves data volume for specified entity
(define-private (get-entity-volume (entity-id uint))
  (default-to u0
    (get data-volume
      (map-get? digital-asset-registry { entity-id: entity-id })
    )
  )
)

;; Registers new digital asset with comprehensive metadata
(define-public (register-digital-asset 
  (asset-name (string-ascii 64))
  (data-volume uint)
  (asset-details (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (entity-id (+ (var-get entity-counter) u1))
    )
    ;; Input validation checks
    (asserts! (> (len asset-name) u0) ERR_INVALID_PARAMETERS)
    (asserts! (< (len asset-name) u65) ERR_INVALID_PARAMETERS)
    (asserts! (> data-volume u0) ERR_VALIDATION_FAILED)
    (asserts! (< data-volume u1000000000) ERR_VALIDATION_FAILED)
    (asserts! (> (len asset-details) u0) ERR_INVALID_PARAMETERS)
    (asserts! (< (len asset-details) u129) ERR_INVALID_PARAMETERS)
    (asserts! (validate-tag-collection classification-tags) ERR_CATEGORY_INVALID)

    ;; Store entity in registry
    (map-insert digital-asset-registry
      { entity-id: entity-id }
      {
        asset-name: asset-name,
        controller-address: tx-sender,
        data-volume: data-volume,
        registration-block: block-height,
        asset-details: asset-details,
        classification-tags: classification-tags
      }
    )

    ;; Grant creator automatic access
    (map-insert access-control-ledger
      { entity-id: entity-id, accessor-address: tx-sender }
      { permission-granted: true }
    )

    ;; Advance entity counter
    (var-set entity-counter entity-id)
    (ok entity-id)
  )
)

;; Transfers controller rights to new principal
(define-public (transfer-control (entity-id uint) (new-controller principal))
  (let
    (
      (entity-data (unwrap! (map-get? digital-asset-registry { entity-id: entity-id }) ERR_ENTITY_NOT_FOUND))
    )
    ;; Authorization verification
    (asserts! (check-entity-exists entity-id) ERR_ENTITY_NOT_FOUND)
    (asserts! (is-eq (get controller-address entity-data) tx-sender) ERR_OPERATION_DENIED)

    ;; Update controller assignment
    (map-set digital-asset-registry
      { entity-id: entity-id }
      (merge entity-data { controller-address: new-controller })
    )
    (ok true)
  )
)

;; Updates entity metadata preserving identifier
(define-public (modify-asset-metadata 
  (entity-id uint)
  (new-name (string-ascii 64))
  (new-volume uint)
  (new-details (string-ascii 128))
  (new-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (entity-data (unwrap! (map-get? digital-asset-registry { entity-id: entity-id }) ERR_ENTITY_NOT_FOUND))
    )
    ;; Authorization and validation
    (asserts! (check-entity-exists entity-id) ERR_ENTITY_NOT_FOUND)
    (asserts! (is-eq (get controller-address entity-data) tx-sender) ERR_OPERATION_DENIED)
    (asserts! (> (len new-name) u0) ERR_INVALID_PARAMETERS)
    (asserts! (< (len new-name) u65) ERR_INVALID_PARAMETERS)
    (asserts! (> new-volume u0) ERR_VALIDATION_FAILED)
    (asserts! (< new-volume u1000000000) ERR_VALIDATION_FAILED)
    (asserts! (> (len new-details) u0) ERR_INVALID_PARAMETERS)
    (asserts! (< (len new-details) u129) ERR_INVALID_PARAMETERS)
    (asserts! (validate-tag-collection new-tags) ERR_CATEGORY_INVALID)

    ;; Execute metadata update
    (map-set digital-asset-registry
      { entity-id: entity-id }
      (merge entity-data { 
        asset-name: new-name, 
        data-volume: new-volume, 
        asset-details: new-details, 
        classification-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; Creates integrity checkpoint for tamper detection
(define-public (create-integrity-checkpoint 
  (entity-id uint) 
  (hash-value (buff 32)) 
  (context-note (string-ascii 64))
)
  (let
    (
      (entity-data (unwrap! (map-get? digital-asset-registry { entity-id: entity-id }) ERR_ENTITY_NOT_FOUND))
      (current-count (default-to u0 (get total-checkpoints (map-get? checkpoint-tracker { entity-id: entity-id }))))
      (checkpoint-number (+ current-count u1))
      (has-permission (is-some (map-get? access-control-ledger { entity-id: entity-id, accessor-address: tx-sender })))
      (is-controller (is-eq (get controller-address entity-data) tx-sender))
    )
    ;; Access validation
    (asserts! (check-entity-exists entity-id) ERR_ENTITY_NOT_FOUND)
    (asserts! (or has-permission is-controller) ERR_OPERATION_DENIED)
    (asserts! (is-eq (len hash-value) u32) ERR_VALIDATION_FAILED)
    (asserts! (> (len context-note) u0) ERR_INVALID_PARAMETERS)
    (asserts! (< (len context-note) u65) ERR_INVALID_PARAMETERS)

    ;; Store checkpoint data
    (map-set integrity-checkpoints
      { entity-id: entity-id, checkpoint-number: checkpoint-number }
      {
        hash-value: hash-value,
        verifier-address: tx-sender,
        verification-block: block-height,
        checkpoint-status: "VERIFIED"
      }
    )

    ;; Increment checkpoint counter
    (map-set checkpoint-tracker
      { entity-id: entity-id }
      { total-checkpoints: checkpoint-number }
    )
    (ok checkpoint-number)
  )
)

;; Records access pattern for anomaly detection
(define-public (record-access-pattern (entity-id uint) (access-type (string-ascii 32)))
  (let
    (
      (entity-data (unwrap! (map-get? digital-asset-registry { entity-id: entity-id }) ERR_ENTITY_NOT_FOUND))
      (current-stats (default-to 
        { total-accesses: u0, first-access-block: block-height, latest-access-block: block-height, consecutive-accesses: u0, max-burst-rate: u0 }
        (map-get? activity-monitoring { entity-id: entity-id, accessor-address: tx-sender })
      ))
      (block-gap (- block-height (get latest-access-block current-stats)))
      (is-burst (< block-gap u10))
      (new-consecutive (if is-burst (+ (get consecutive-accesses current-stats) u1) u1))
    )
    ;; Validation checks
    (asserts! (check-entity-exists entity-id) ERR_ENTITY_NOT_FOUND)
    (asserts! (> (len access-type) u0) ERR_INVALID_PARAMETERS)
    (asserts! (< (len access-type) u33) ERR_INVALID_PARAMETERS)

    ;; Verify not restricted
    (asserts! (not (default-to false (get is-restricted (map-get? access-restrictions { restricted-address: tx-sender })))) ERR_OPERATION_DENIED)

    ;; Update activity statistics
    (map-set activity-monitoring
      { entity-id: entity-id, accessor-address: tx-sender }
      {
        total-accesses: (+ (get total-accesses current-stats) u1),
        first-access-block: (get first-access-block current-stats),
        latest-access-block: block-height,
        consecutive-accesses: new-consecutive,
        max-burst-rate: (if (> new-consecutive (get max-burst-rate current-stats)) 
                             new-consecutive 
                             (get max-burst-rate current-stats))
      }
    )

    ;; Apply restriction for suspicious activity
    (if (> new-consecutive u50)
      (map-set access-restrictions
        { restricted-address: tx-sender }
        {
          is-restricted: true,
          restriction-reason: "Suspicious access pattern detected",
          restriction-block: block-height
        }
      )
      true
    )

    (ok (+ (get total-accesses current-stats) u1))
  )
)

;; Initiates multi-signature governance proposal
(define-public (create-governance-proposal 
  (subject-entity uint) 
  (action-type (string-ascii 32)) 
  (target-address (optional principal)) 
  (required-approvals uint)
)
  (let
    (
      (entity-data (unwrap! (map-get? digital-asset-registry { entity-id: subject-entity }) ERR_ENTITY_NOT_FOUND))
      (proposal-id (+ (var-get proposal-counter) u1))
      (deadline-block (+ block-height u1440))
    )
    ;; Authorization validation
    (asserts! (check-entity-exists subject-entity) ERR_ENTITY_NOT_FOUND)
    (asserts! (is-eq (get controller-address entity-data) tx-sender) ERR_OPERATION_DENIED)
    (asserts! (> (len action-type) u0) ERR_INVALID_PARAMETERS)
    (asserts! (< (len action-type) u33) ERR_INVALID_PARAMETERS)
    (asserts! (>= required-approvals u2) ERR_VALIDATION_FAILED)
    (asserts! (<= required-approvals u10) ERR_VALIDATION_FAILED)

    ;; Record proposer approval
    (map-set approval-records
      { proposal-id: proposal-id, voter-address: tx-sender }
      { has-approved: true }
    )

    ;; Advance proposal counter
    (var-set proposal-counter proposal-id)
    (ok proposal-id)
  )
)

;; Grants time-limited access with privilege levels
(define-public (grant-temporary-access 
  (entity-id uint) 
  (recipient-address principal) 
  (block-duration uint) 
  (access-level uint)
)
  (let
    (
      (entity-data (unwrap! (map-get? digital-asset-registry { entity-id: entity-id }) ERR_ENTITY_NOT_FOUND))
      (valid-until-block (+ block-height block-duration))
    )
    ;; Authorization validation
    (asserts! (check-entity-exists entity-id) ERR_ENTITY_NOT_FOUND)
    (asserts! (is-eq (get controller-address entity-data) tx-sender) ERR_OPERATION_DENIED)
    (asserts! (> block-duration u0) ERR_VALIDATION_FAILED)
    (asserts! (<= block-duration u1000000) ERR_VALIDATION_FAILED)
    (asserts! (>= access-level u1) ERR_VALIDATION_FAILED)
    (asserts! (<= access-level u5) ERR_VALIDATION_FAILED)
    (ok valid-until-block)
  )
)

;; Stores auditable operation record
(define-public (log-operation 
  (entity-id uint) 
  (action-description (string-ascii 32)) 
  (additional-context (string-ascii 64))
)
  (let
    (
      (entity-data (unwrap! (map-get? digital-asset-registry { entity-id: entity-id }) ERR_ENTITY_NOT_FOUND))
      (current-count (default-to u0 (get total-operations (map-get? operation-counter { entity-id: entity-id }))))
      (sequence-number (+ current-count u1))
    )
    ;; Validation checks
    (asserts! (check-entity-exists entity-id) ERR_ENTITY_NOT_FOUND)
    (asserts! (> (len action-description) u0) ERR_INVALID_PARAMETERS)
    (asserts! (< (len action-description) u33) ERR_INVALID_PARAMETERS)
    (asserts! (> (len additional-context) u0) ERR_INVALID_PARAMETERS)
    (asserts! (< (len additional-context) u65) ERR_INVALID_PARAMETERS)

    ;; Record operation in audit trail
    (map-set operation-audit-trail
      { entity-id: entity-id, sequence-number: sequence-number }
      {
        operator-address: tx-sender,
        action-description: action-description,
        block-number: block-height,
        additional-context: additional-context
      }
    )

    ;; Update operation count
    (map-set operation-counter
      { entity-id: entity-id }
      { total-operations: sequence-number }
    )

    (ok sequence-number)
  )
)

;; Helper for individual permission assignment
(define-private (grant-single-permission (recipient-address principal) (entity-id uint))
  (begin
    (map-set access-control-ledger
      { entity-id: entity-id, accessor-address: recipient-address }
      { permission-granted: true }
    )
    entity-id
  )
)

;; Grants permissions to multiple principals atomically
(define-public (grant-bulk-permissions (entity-id uint) (recipient-list (list 20 principal)))
  (let
    (
      (entity-data (unwrap! (map-get? digital-asset-registry { entity-id: entity-id }) ERR_ENTITY_NOT_FOUND))
    )
    ;; Authorization validation
    (asserts! (check-entity-exists entity-id) ERR_ENTITY_NOT_FOUND)
    (asserts! (is-eq (get controller-address entity-data) tx-sender) ERR_OPERATION_DENIED)
    (asserts! (> (len recipient-list) u0) ERR_VALIDATION_FAILED)
    (asserts! (<= (len recipient-list) u20) ERR_VALIDATION_FAILED)

    ;; Execute bulk permission grant
    (fold grant-single-permission recipient-list entity-id)
    (ok (len recipient-list))
  )
)

