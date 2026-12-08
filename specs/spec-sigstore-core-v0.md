# Sigstore Core Plugin Specification

## Plugin Identity

- **Slug:** `sigstore_core`
- **Display name:** TAP Sigstore Core
- **Description:** Library plugin that owns Sigstore-ecosystem models, edges, and the canonical TAP-side helpers for verifying Sigstore signature bundles and decomposing them into graph data.
- **Shape:** Library plugin. v0 registers no collector, no panel, and no page.
- **Public Python API:**
  - `sigstore_core.verify.verify_bundle(body, bundle, *, policy, run_context)` — verifies a Sigstore bundle; returns a `VerificationResult`. `run_context` is the calling run's `ctx`. See `req-sigstore-core-verify`.
  - `sigstore_core.verify.verify_dsse_bundle(bundle, *, policy, run_context, expected_payload_type=...)` — verifies a Sigstore bundle carrying a DSSE envelope (in-toto attestation) and returns the verified payload bytes in a `DsseVerificationResult`. See `req-sigstore-core-dsse`.
  - `sigstore_core.statement.extract_predicate(payload, *, expected_subject_sha256, expected_predicate_type)` — checks a verified in-toto Statement's subject digest and `predicateType` and returns the exact predicate bytes. See `req-sigstore-core-statement`.
  - `sigstore_core.decompose.bundle_to_grift_fragment(result, *, anchor_entity_id, policy, dimensions, signing_identity_entity_id=None)` — turns a verified bundle into a `GriftFragment` callers merge into their own GRIFT batch. See `req-sigstore-core-decompose`.
- **Models** (see `req-sigstore-core-models`): `rekor_log_entry`, `sigstore_ca`.
- **Edge types** (see `req-sigstore-core-edges`): `ATTESTED_BY_LOG_ENTRY`, `CERT_ISSUED_BY_CA`, `SIGNED_BY_IDENTITY`.
- **Default dimensions** (see `req-sigstore-core-dimensions`):
  - `sigstore.platform = "public-good"` on every `sigstore_core`-owned node and edge.
  - `sigstore.ca_kind = "fulcio"` on `sigstore_ca` nodes.
  - `sigstore.log_kind = "rekor"` on `rekor_log_entry` nodes.

## Philosophy

`sigstore_core` makes demo-visible Sigstore verification evidence navigable on
the TAP grid as graph data, and owns the canonical Python helpers other
plugins call to verify Sigstore signature bundles and decompose them into
nodes and edges. The plugin is deliberately narrower than "full Sigstore
root-of-trust modeling" — v0 captures the public-good Rekor-backed bundle
shape that current TAP consumers actually emit, and explicitly defers
adjacent shapes (RFC3161 timestamp-only bundles, witness consensus,
multi-policy re-verification, etc.).

It is a **library plugin**. v0 does not register a `tap_cares` collector.
Consumer plugins fetch signed artifacts through their own collection paths and
call into `sigstore_core` to (a) verify the bundle and (b) turn the verified
bundle into GRIFT fragments that slot into the consumer's own batch.

The shape exists because Sigstore concepts — Rekor log entries, the Fulcio CA,
the trust chain that ties a signed artifact to a signing identity — are
ecosystem concepts. They deserve their own home so any consumer that ingests
cosign-signed evidence (GitHub Actions attestations, container-image
signatures, signed compliance artifacts, etc.) can reuse the models, edges,
and verification helpers without re-inventing them.

## Roadmap Alignment

Governing step: `step-rampart-sam-demo` in `plan/road-rampart.md`.

This work directly supports the active Done-Test by making the trust chain
behind signed evidence navigable in the graph. After this plugin lands and
the relevant consumer collector is migrated to use it, the demo story becomes:
click a signed artifact entity -> walk one hop to the Rekor log entry that
recorded its signature -> walk one more hop to the Sigstore CA that issued the
signing cert and to the workflow identity that signed it.

## Prior Art

`sigstore-python` is the upstream verification library. An equivalent helper
already exists inside a consumer plugin and is the proof-of-shape for the v0
public API; this plugin lifts that helper to `sigstore_core.verify`
essentially unchanged, and adds a sibling `sigstore_core.decompose` module
that turns a verified bundle into a GRIFT fragment. The plugin does not
re-implement Sigstore primitives; it wraps them. Consumer-side migration
steps (removing the inline verify module, switching imports) live in each
affected consumer plugin's own spec, not here.

Cartography, CloudQuery, Steampipe, and ScoutSuite do not model Sigstore or
Rekor as graph data. The closest prior art is `cosign`'s own command surface
(`cosign verify`, `cosign tree`) and the structure of the Sigstore bundle
format itself, which the plugin treats as input. There is no broader OSS
template to borrow from here.

## Goals

|   |   |   |
| :---: | --- | --- |
| 1. | Trust-Chain-Visible | Rekor entries and the Sigstore CA become first-class graph nodes; the chain from a signed artifact through Rekor and the CA to the signing workflow identity is walkable. |
| 2. | Library Plugin | v0 ships no collector. The plugin's public surface is Python helpers consumer collectors call. |
| 3. | Single Verify Surface | One canonical `verify_bundle` helper that every TAP plugin uses to verify a Sigstore bundle. |
| 4. | Bundle-Decompose Helper | One canonical helper that turns a verified bundle into a GRIFT fragment consumers merge into their batch. |
| 5. | Plugin-Owned Dep | The `sigstore` Python library is declared in `plugins/sigstore_core/pyproject.toml` via the root uv workspace pattern, following the precedent github_core landed for `PyYAML` (first proof of `req-plugin-arch-python-deps`). Consumers import only from `sigstore_core.*`. |
| 6. | Polymorphic Anchor | The "signed entity" side of `ATTESTED_BY_LOG_ENTRY` is intentionally polymorphic; the plugin does not constrain which entity types may anchor a Rekor entry. |
| 7. | Rekor-Backed Bundles Only | v0 supports Sigstore bundles whose verification rests on a Rekor transparency-log inclusion proof. Timestamp-only bundles (RFC3161) and non-Rekor transparency networks are explicitly deferred. |
| 8. | Verdict Lives On The Edge | Verification is a fact about (artifact bytes + bundle + policy + verification time), not an immutable property of the Rekor entry. The verdict and the policy that produced it live on the `ATTESTED_BY_LOG_ENTRY` edge; the Rekor entry node stores only immutable transparency-log facts. |

## Requirements

| RID | Name | Status | Notes |
| --- | --- | :---: | --- |
| req-sigstore-core-scope | [Plugin Scope](#plugin-scope) | Implemented | Library plugin; models + edges + verify/decompose helpers. Installed, migrated, types/edge-constraints registered; consumed by samsite's compliance collector (nodes/edges live on the grid) |
| req-sigstore-core-models | [Model Set](#model-set) | Implemented | `rekor_log_entry`, `sigstore_ca` |
| req-sigstore-core-edges | [Edge Vocabulary](#edge-vocabulary) | Implemented | `ATTESTED_BY_LOG_ENTRY`, `CERT_ISSUED_BY_CA`, `SIGNED_BY_IDENTITY`, `IDENTITY_VOUCHED_BY_ISSUER` (hotlinked) |
| req-sigstore-core-no-collector | [No Collector In v0](#no-collector-in-v0) | Implemented | `apps.py` is `pass`; no `tap_cares` registration |
| req-sigstore-core-verify | [Verify Helper](#verify-helper) | Implemented | `sigstore_core.verify.verify_bundle(...)` exists with documented signature, three-state result, failure codes, and Rekor-only enforcement. Consumer migration (samsite, `-8`) is done — its inline verify module was removed and it now calls `verify_bundle`. |
| req-sigstore-core-dsse | [DSSE Verify Helper](#dsse-verify-helper) | Implemented | `sigstore_core.verify.verify_dsse_bundle(...)`: DSSE-envelope bundles (in-toto attestations) verified with the same Rekor fence, policy translation and never-raises contract as `verify_bundle`; returns the verified payload bytes. Tested against real recorded GitHub attestation bundles with a vendored trust root; one gated live test |
| req-sigstore-core-statement | [In-Toto Statement Helper](#in-toto-statement-helper) | Implemented | `sigstore_core.statement.extract_predicate(...)`: subject sha256 + `predicateType` check; returns the exact predicate bytes from the signed payload (no re-serialisation) |
| req-sigstore-core-decompose | [Decompose Helper](#decompose-helper) | Implemented | `sigstore_core.decompose.bundle_to_grift_fragment(...)` exists; returns `GriftFragment` with the documented pieces (CA + entry + 2 edges, plus optional `SIGNED_BY_IDENTITY` and hotlinked `IDENTITY_VOUCHED_BY_ISSUER`) |
| req-sigstore-core-policy | [Verification Policy Shape](#verification-policy-shape) | Implemented | `GitHubWorkflowPolicy` dataclass + translation to `sigstore-python` policy live in `verify.py` |
| req-sigstore-core-dimensions | [Dimension Strategy](#dimension-strategy) | Implemented | `sigstore.platform`, `sigstore.ca_kind`, `sigstore.log_kind` set on model defaults and edge defaults |
| req-sigstore-core-python-deps | [Plugin Python Dependency](#plugin-python-dependency) | Implemented | `sigstore` is plugin-owned: declared in `plugins/sigstore_core/pyproject.toml`, registered as a `[tool.uv.workspace]` member, removed from the root `pyproject.toml`. Installs via `uv sync --all-packages`, mirroring github_core's PyYAML |
| req-sigstore-core-disclosure | [Verification Disclosure](#verification-disclosure) | Implemented | Verdict + failure code/detail + applied policy live as `ATTESTED_BY_LOG_ENTRY` edge attributes per the spec |
| req-sigstore-core-testing-backlog | [Live-Bundle Verification Testing (Backlog)](#live-bundle-verification-testing-backlog) | Backlog | v0 ships hermetic unit tests only; happy-path verification against a real Rekor-backed bundle waits for the platform live-integration harness |
| req-sigstore-core-nongoals | [v0 Non-Goals](#v0-non-goals) | Implemented | RFC3161 bundles, dedicated verification node, live Rekor pull, OIDC issuer node, checkpoint nodes, witness/cosigning, attestation graph models (DSSE verification itself is in scope: `req-sigstore-core-dsse`) |

### Plugin Scope
----
RID: `req-sigstore-core-scope`

Status: `Implemented`

`sigstore_core` is a library plugin that ships:

- Two TAP model types: `rekor_log_entry` and `sigstore_ca`.
- Four edge type declarations: `ATTESTED_BY_LOG_ENTRY`, `CERT_ISSUED_BY_CA`, `SIGNED_BY_IDENTITY`, and `IDENTITY_VOUCHED_BY_ISSUER` (the last hotlink-backed against `rekor_log_entry.signing_identity_issuer`).
- A `sigstore_core.verify` Python module exposing the canonical
  `verify_bundle(...)` function.
- A `sigstore_core.decompose` Python module exposing the canonical
  `bundle_to_grift_fragment(...)` function.
- Plugin-local declaration of the `sigstore` Python library dependency.

The plugin does not run a collector in v0. It does not poll Rekor, Fulcio, or
any other endpoint. Its runtime surface is its Python helper modules; its
graph surface is the model and edge types other plugins write to.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-scope-1 | Library Shape | Implemented | The plugin registers no collectors; its public Python API is `sigstore_core.verify` and `sigstore_core.decompose`. | |
| req-sigstore-core-scope-2 | Models Owned Here | Implemented | `rekor_log_entry` and `sigstore_ca` are owned by `sigstore_core`, not by any consumer plugin. | |
| req-sigstore-core-scope-3 | Edges Owned Here | Implemented | `ATTESTED_BY_LOG_ENTRY`, `CERT_ISSUED_BY_CA`, `SIGNED_BY_IDENTITY`, and `IDENTITY_VOUCHED_BY_ISSUER` are declared by `sigstore_core`. | Consumer plugins emit instances. |

### Model Set
----
RID: `req-sigstore-core-models`

Status: `Implemented`

The v0 model set is intentionally small. Two node types cover the trust chain
visible in any Sigstore bundle today.

Models:

- `rekor_log_entry` — one node per `(log_key_id, log_index)` pair. Represents one signed-artifact entry in a Rekor transparency log. Stores only immutable facts about the Rekor entry; verification verdict lives on the `ATTESTED_BY_LOG_ENTRY` edge.
- `sigstore_ca` — one node per CA URL. Represents a certificate authority (v0: only the Sigstore public-good Fulcio instance, but `ca_kind` and `ca_url` leave room for private Fulcio deployments and future non-Fulcio CAs).

#### Identity

Natural-key inputs:

| Model | Natural Key |
| --- | --- |
| `rekor_log_entry` | `(log_key_id, log_index)` |
| `sigstore_ca` | `ca_url` |

Entity IDs are deterministic UUIDv5 values over the model type and natural key.
`log_key_id` is the Rekor log's signing-key identifier as carried in the
bundle's inclusion proof (a hex digest, sometimes called the log ID). It is
the strongest canonical identifier because it identifies *which* log signed
the inclusion proof; the public-good log has one well-known value but private
Rekor deployments each have their own. The log's URL (display-origin) is
captured as a regular field but is not used for identity, because the same
log can be reachable through multiple URLs and a URL alone cannot disambiguate
between logs that happen to be hosted at the same address over time. The
Rekor entry UUID is captured as a regular field when present but is not used
for entity identity (it does not survive re-shaping of the entry).

#### Fields

`rekor_log_entry` (immutable transparency-log facts only):

| Field | Type | Required | Meaning |
| --- | --- | :---: | --- |
| `log_key_id` | string | yes | Rekor log signing-key identifier from the inclusion proof. |
| `log_index` | int | yes | Position in the Rekor log. |
| `rekor_log_url` | string | no | Display-origin URL the bundle was logged against (e.g. `https://rekor.sigstore.dev`) when known. |
| `integrated_time` | string | yes | ISO 8601 UTC; when Rekor accepted the entry. |
| `entry_uuid` | string | no | Rekor's own entry UUID, when present in the bundle. |
| `tree_id` | string | no | Merkle tree id at inclusion. |
| `tree_size_at_inclusion` | int | no | Tree size at inclusion. |
| `root_hash_at_inclusion` | string | no | Signed root hash at inclusion. |
| `entry_kind` | string | yes | `hashedrekord`, `dsse`, `intoto`, etc. |
| `artifact_digest_alg` | string | no | e.g. `sha256`. |
| `artifact_digest` | string | no | Hex digest of the artifact this entry attests to. |
| `signing_identity_uri` | string | yes | SAN URI from the signing cert (e.g. workflow identity). |
| `signing_identity_issuer` | string | yes | OIDC issuer URL embedded in the cert. |

Verification verdict, the policy that produced it, the verification time, and
failure code/detail are *not* fields on this node — they live on the
`ATTESTED_BY_LOG_ENTRY` edge from the signed entity to this entry. See [Edge
Vocabulary](#edge-vocabulary).

`sigstore_ca`:

| Field | Type | Required | Meaning |
| --- | --- | :---: | --- |
| `ca_url` | string | yes | CA endpoint URL (e.g. `https://fulcio.sigstore.dev`). |
| `ca_name` | string | yes | Human-friendly name (e.g. `Sigstore Public Good Fulcio`). |
| `ca_kind` | string | yes | `fulcio` in v0; leaves room for non-Fulcio CAs. |
| `trust_root_source` | string | yes | Where the verifier obtained the trust root for this CA (`tuf-public-good` in v0). |
| `trust_root_fetched_at` | string | no | ISO 8601 UTC when the verifier last refreshed the TUF trust root, when known. |

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-models-1 | Models Declared | Implemented | The plugin declares the two v0 model types listed above. | |
| req-sigstore-core-models-2 | Deterministic Identity | Implemented | Both models use deterministic UUIDv5 identity based on their natural keys. | |
| req-sigstore-core-models-3 | Immutable Facts Only | Implemented | `rekor_log_entry` stores only immutable transparency-log facts; verification verdict and policy-applied attributes live on the `ATTESTED_BY_LOG_ENTRY` edge, not the node. | A `rekor_log_entry` only exists if `verify_bundle` parsed the bundle. |
| req-sigstore-core-models-4 | CA Kind Field | Implemented | `sigstore_ca.ca_kind` is a string field that defaults to `fulcio` in v0 but is not constrained to it at the model level. | Future non-Fulcio CAs need no schema change. |

### Edge Vocabulary
----
RID: `req-sigstore-core-edges`

Status: `Implemented`

Edges express the trust chain a verifier walks from a signed entity to the CA
that issued its signing cert.

V0 edge types:

| Edge | Direction | Meaning |
| --- | --- | --- |
| `ATTESTED_BY_LOG_ENTRY` | signed entity -> `rekor_log_entry` | "This entity's signature was logged in Rekor at this entry, verified under this policy at this time." |
| `CERT_ISSUED_BY_CA` | `rekor_log_entry` -> `sigstore_ca` | "The signing cert for this entry was issued by this CA." |
| `SIGNED_BY_IDENTITY` | `rekor_log_entry` -> `github_workflow` | "The Fulcio cert for this entry asserts this GitHub workflow as the signing identity." |
| `IDENTITY_VOUCHED_BY_ISSUER` | `rekor_log_entry` -> `oidc_issuer` | "The signing identity was vouched for by this OIDC issuer (Fulcio bound the cert to an identity from it)." **Hotlink-backed** (`mode: exact`, `scalar` selector): the edge mirrors `rekor_log_entry.signing_identity_issuer` so it cannot drift from the field. Converges with the AWS federation path on the same `oidc_issuer` node (`github_core`-owned). |
| `REQUESTS_SIGSTORE_SIGNATURE` | `github_workflow` -> `sigstore_ca` | "This workflow requested a keyless signing cert from this Fulcio CA — the cert-request step that precedes the Rekor-logged signature." Unlike the other four (which read as the verifier's walk outward from the entry), this is the *action* edge from the signing identity. Caller-supplied identity (same precondition as `SIGNED_BY_IDENTITY`); emitted by `bundle_to_grift_fragment` when a signing identity resolves. Named specifically to disambiguate from other signing schemes. v0 source narrow (`github_workflow`). |

**Renamed 2026-09-09** (`unified-systems-com/sigstore-core-tap#4`): `ATTESTED_BY` ->
`ATTESTED_BY_LOG_ENTRY`, `CERT_ISSUED_BY` -> `CERT_ISSUED_BY_CA`, `IDENTITY_VOUCHED_BY` ->
`IDENTITY_VOUCHED_BY_ISSUER`, to satisfy core's edge-naming rule (`req-tap-plugin-edge-naming`,
`trailing-preposition`: a slug must name the object it acts on, not end in a preposition).
Direction is unchanged on all three — the catalog above deliberately reads as the verifier's
walk outward from the entry, and the issuer edge's source is pinned by the hotlink. Edge ids
derive from the slug, so migration `0003_retire_renamed_edge_types` deleted rows of the retired
types on an upgraded grid; the consumer's next collection re-emits them under the new names. That
migration was retired by the TAP 0.6.0 reset to one `0001_baseline`: a fresh install never holds
the retired types, so there is nothing for it to delete.

The source side of `ATTESTED_BY_LOG_ENTRY` is intentionally polymorphic. The plugin
declares the edge type but does not constrain which entity types may anchor a
Rekor entry. Consumer collectors emit `ATTESTED_BY_LOG_ENTRY` from whatever they signed
(signed evidence documents, container images, IaC artifacts, attestation
statements, etc.).

#### ATTESTED_BY_LOG_ENTRY Edge Attributes

`ATTESTED_BY_LOG_ENTRY` carries the verification verdict and the policy that produced
it. The Rekor entry node is immutable; the same entry can be verified under
different policies, at different times, with different results, and each
verdict belongs to the relationship rather than the entry. The edge
attributes:

| Attribute | Type | Required | Meaning |
| --- | --- | :---: | --- |
| `signature_verified` | bool | yes | The absolute verdict from `verify_bundle`. `True` if all checks passed under the supplied policy; `False` otherwise. |
| `verified_at` | string | yes | ISO 8601 UTC of the verification call that produced this verdict. |
| `policy_kind` | string | yes | The kind of policy applied. v0 emits only `github_workflow`. |
| `policy_oidc_issuer` | string | yes | OIDC issuer URL the policy required. |
| `policy_github_repository` | string | no | GitHub repo the policy required (when `policy_kind = github_workflow`). |
| `policy_workflow_identity_uri` | string | no | Exact SAN URI the policy required, when supplied. |
| `policy_workflow_ref` | string | no | Git ref the policy required, when supplied. |
| `policy_workflow_sha` | string | no | Commit SHA the policy required, when supplied. |
| `policy_build_signer_digest` | string | no | Build Signer Digest (commit of the signing workflow file) the policy required, when supplied. |
| `verification_failure_code` | string | no | Short machine-readable failure tag when `signature_verified` is `False` (e.g. `policy_mismatch`, `cert_chain`, `rekor_proof`, `signature`, `bundle_parse`, `unexpected`). Empty when verified. |
| `verification_failure_detail` | string | no | Human-readable detail string from the verifier when `signature_verified` is `False`. Empty when verified. |

Re-verification under the same policy updates the edge attributes (verdict +
verified_at + any new failure detail) in place. Verifying the same bundle
under a *different* policy is a v0 surface limitation: there is one
`ATTESTED_BY_LOG_ENTRY` edge per `(signed entity, rekor_log_entry)` pair, so the second
verification overwrites the first. A dedicated `sigstore_verification` node
type is the v1 candidate for multi-policy / full-history verification (see
non-goals).

#### SIGNED_BY_IDENTITY Edge

`SIGNED_BY_IDENTITY` targets `github_workflow` in v0 because that is the
identity shape `GitHubWorkflowPolicy` enforces and the only identity kind any
TAP consumer currently signs against. The target side is open to future
identity-node types (raw email identities, GitLab workflows, etc.) as those
policy descriptors and identity nodes arrive; v0 does not enumerate them.

The edge is **caller-supplied**, not internally resolved. The decompose
helper accepts an optional `signing_identity_entity_id: str | None` parameter;
when supplied, the helper emits one `SIGNED_BY_IDENTITY` edge to that entity.
The caller is responsible for resolving the bundle's `signing_identity_uri`
to a concrete entity before calling the helper. This keeps `sigstore_core`
out of cross-plugin graph reads and avoids embedding identity-resolution
policy in the verification helper.

For the `github_workflow` target specifically (the v0 shape), the SAN URI
encodes `(owner, repo, workflow_path, ref)` — for example
`https://github.com/<owner>/<repo>/.github/workflows/<file>@refs/heads/main`.
`github_core` keys `github_workflow` on `(full_name, workflow_id_int)` where
`full_name = "owner/repo"` and `workflow_id_int` is GitHub's numeric
workflow id; that numeric id is *not* in the SAN URI. The supported
resolution path for callers is therefore:

1. Parse the SAN URI to extract `full_name` (`<owner>/<repo>`) and `path` (`.github/workflows/<file>`).
2. Search `github_workflow` for a node matching both `full_name` and `path` (`github_workflow.path` is `db_index=True` in github_core v0).
3. Pass the resolved entity id as `signing_identity_entity_id` to `bundle_to_grift_fragment`.

The `@<ref>` suffix is not part of `github_workflow` identity — one workflow
definition runs on many refs — so it is not used for matching here. Callers
that want ref-level binding express it via `GitHubWorkflowPolicy.workflow_ref`
(verifier-side enforcement) and via the `policy_workflow_ref` attribute on
the `ATTESTED_BY_LOG_ENTRY` edge (so the bound ref is visible without re-running
verification).

A declarative grid-link-manifest path (mirroring github_core's
`github_grid_link_manifest.json` shape) is open as a follow-up: the
composite `(full_name, path)` lookup is a tighter fit for a `custom_fn`
resolver than for the existing single-`source_field_path` rule shape, so
v0 keeps the resolution in caller code rather than declaring a manifest rule
inside sigstore_core. Hotlink-based auto-resolution remains an option
callers may build on top of the helper, not something the helper drives
itself.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-edges-1 | Trust Chain | Implemented | The four edge types are declared and constrained. | |
| req-sigstore-core-edges-7 | Issuer Edge Hotlinked | Implemented | `IDENTITY_VOUCHED_BY_ISSUER` (rekor_log_entry -> oidc_issuer) is hotlink-backed (`mode: exact`, `scalar` selector on `signing_identity_issuer`), so the edge cannot drift from the field. Emitted only when the caller supplies a resolved `oidc_issuer` entity id AND the bundle carries a signing issuer. | Caller-supplied target, like `SIGNED_BY_IDENTITY`; the oidc_issuer node is `identity_core`-owned. The hotlink fits here because the rekor entry both stores the issuer and (via its writer) emits the edge — unlike the AWS-side `TRUSTS_ISSUER`. |
| req-sigstore-core-edges-2 | Polymorphic Anchor | Implemented | `ATTESTED_BY_LOG_ENTRY` does not constrain its source entity type at the platform level. | |
| req-sigstore-core-edges-3 | Decompose Emits CA Chain | Implemented | `bundle_to_grift_fragment` emits exactly one `ATTESTED_BY_LOG_ENTRY` and exactly one `CERT_ISSUED_BY_CA` per call. | |
| req-sigstore-core-edges-4 | Verdict On Edge | Implemented | The verification verdict, the policy that produced it, and the verification time are recorded as attributes of the `ATTESTED_BY_LOG_ENTRY` edge, not as fields on `rekor_log_entry`. | |
| req-sigstore-core-edges-5 | Identity Edge Caller-Supplied | Implemented | `SIGNED_BY_IDENTITY` is emitted only when the caller passes a resolved identity entity id to the decompose helper. The helper performs no cross-plugin graph reads of its own. | |
| req-sigstore-core-edges-6 | Github_Core Optional For Helper | Implemented | The decompose helper runs without `github_core` installed; in that mode `SIGNED_BY_IDENTITY` is simply not emitted (no caller can supply a target entity id). | The `signing_identity_uri` field on the Rekor entry remains, so the identity is still visible as data. |

### No Collector In v0
----
RID: `req-sigstore-core-no-collector`

Status: `Implemented`

The plugin registers no `tap_cares` collector capability in v0. Bundle
fetching is done by whoever owns the signed artifact's source — the collector
that pulls the underlying signed evidence also pulls its sibling bundle. The
plugin's role is to verify the bundle a caller already has, and to decompose
it into graph data the caller stitches into their own GRIFT batch.

Live Rekor pulling — querying `rekor.sigstore.dev` independently to confirm an
entry, or to search by digest — is the natural v1 collector candidate and is
explicitly deferred in non-goals.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-no-collector-1 | No Collector Registered | Implemented | `plugins/sigstore_core/apps.py` registers no collector capability with `tap_cares` in v0. | |
| req-sigstore-core-no-collector-2 | No Network Calls | Implemented | The plugin's helpers issue no outbound network calls of their own beyond the TUF trust-root refresh that `sigstore-python` performs, which runs in a child interpreter whose cache directories are the calling run's scratch (`req-sigstore-core-verify-9`). | |

### Verify Helper
----
RID: `req-sigstore-core-verify`

Status: `Implemented`

`sigstore_core.verify` exposes the canonical verification function every TAP
plugin uses to verify a Sigstore signature bundle.

Signature shape (v0; subject to refinement during implementation):

```python
def verify_bundle(
    body: bytes,
    bundle: bytes,
    *,
    policy: VerificationPolicy,
    run_context: RunContext,
) -> VerificationResult
```

`VerificationResult` is a structured object (dataclass or `TypedDict`) with at
minimum:

| Field | Type | Meaning |
| --- | --- | --- |
| `signature_verified` | `bool \| None` | `True` if all of signature, cert chain, Rekor inclusion proof, and policy match. `False` if any check fails. `None` only if the bundle itself was unparseable. |
| `signed_by` | string | SAN URI from the signing cert. Empty string when the bundle was unparseable. |
| `signing_issuer` | string | OIDC issuer URL from the cert, when extractable. |
| `log_key_id` | string | Rekor log signing-key identifier from the inclusion proof. |
| `rekor_log_url` | string | Display-origin URL the bundle was logged against, when known. |
| `rekor_log_index` | string | The Rekor log index, when extractable from the bundle. |
| `integrated_time` | string | ISO 8601 UTC of the Rekor inclusion, when extractable. |
| `entry_kind` | string | `hashedrekord`, `dsse`, `intoto`, etc., when extractable. |
| `verified_at` | string | ISO 8601 UTC of the verification call. |
| `failure_code` | string | Short machine-readable failure tag when `signature_verified` is `False`; empty otherwise. v0 codes: `bundle_parse`, `no_rekor_proof`, `policy_mismatch`, `cert_chain`, `rekor_proof`, `signature`, `unexpected`. |
| `failure_detail` | string | Human-readable detail string from the verifier when verification fails; empty otherwise. |
| `parsed_bundle` | opaque | The parsed `sigstore.models.Bundle` (or `None`); passed to `decompose` to avoid double-parsing. Not serialized. |

Behavior:

- A bundle that fails to parse yields `signature_verified=None`,
  `failure_code="bundle_parse"`, and empty identity/log fields. Callers can
  distinguish "unknown" (parse failure) from "no" (policy or crypto failure)
  on `signature_verified`.
- A bundle that parses but contains no Rekor inclusion proof (e.g. a
  timestamp-only RFC3161 bundle) yields `signature_verified=False`,
  `failure_code="no_rekor_proof"`. v0 does not verify timestamp-only bundles.
- A bundle that parses with a Rekor proof but fails any check yields
  `signature_verified=False`, with `signed_by` and `signing_issuer` populated
  from the cert (so the failed identity is still visible on the resulting
  node), and `failure_code` set to the most-specific tag the verifier can
  report.
- Verification never raises on a parseable-but-failed bundle. Unexpected
  exceptions from `sigstore-python` are caught and recorded as
  `signature_verified=False`, `failure_code="unexpected"`.
- The internal production `Verifier` is cached per worker lifetime (TUF trust
  root fetching is expensive; one verifier per process is plenty).
- `run_context` is required: the calling run's `ctx` (a `tap_cares` `RunContext`).
  Anything else raises `TypeError` before the bundle is read: it is a caller
  error, not a verdict. The scratch is asked of the run itself, so the TUF files
  go to that run's own scratch by construction, never to a path the caller chose.
  Only the first verification in a worker asks; later calls create no scratch.
  A context with no run behind it (core refuses its scratch) yields a verdict,
  `failure_code="unexpected"`, and writes nothing.

The function does not write to the graph. Its only effects are the TUF
trust-root refresh, whose files land in the calling run's scratch
(`req-sigstore-core-verify-9`), and the returned result.

**Where the TUF cache lives** (tap's plugin storage standard, owner ruling PS3,
`req-tap-plugin-datadir-scratch-env`). `sigstore-python` 4.6.0 keeps its TUF
metadata under `$XDG_DATA_HOME/sigstore-python/tuf` and its target cache under
`$XDG_CACHE_HOME/sigstore-python/tuf`, resolved through `platformdirs`; it
takes no directory argument, so those two variables are its only option. Left
alone they resolve to the home directory in the container's writable layer,
which is lost on recreate and never cleaned. The first verification in a worker
fetches the production trust root in a child interpreter whose environment is
this process's with the run's `ctx.scratch_env()` laid over it, so every TUF file goes
with the run, and this process's own environment is never changed (other threads
may be reading it). The child writes the TUF-verified trusted root inside the
run's scratch, and the worker builds its `Verifier` from it. The cache is used
only inside that one fetch, so run scratch is the right home, not a declared
`cache` `[data_directory]`: nothing needs it after the run, and refetching costs
one small TUF refresh per worker, as an online refresh already did per worker.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-verify-1 | Canonical Function | Implemented | `sigstore_core.verify.verify_bundle` is the single entry point TAP plugins use to verify a Sigstore bundle. | |
| req-sigstore-core-verify-2 | Three-State Result | Implemented | `signature_verified` is `True`, `False`, or `None`, distinguishing parse failure from verification failure. | |
| req-sigstore-core-verify-3 | Never Raises On Verification Failure | Implemented | A parseable bundle that fails verification yields `signature_verified=False`, not an exception. | |
| req-sigstore-core-verify-4 | Failure Code Surfaced | Implemented | A failed verification populates `failure_code` and `failure_detail` so callers can distinguish failure modes without parsing the detail string. | |
| req-sigstore-core-verify-5 | Rekor-Backed Only | Implemented | A parseable bundle lacking a Rekor inclusion proof yields `signature_verified=False`, `failure_code="no_rekor_proof"`. RFC3161 timestamp-only verification is deferred. | |
| req-sigstore-core-verify-6 | Verifier Cached | Implemented | The `sigstore.verify.Verifier` instance is cached per worker lifetime. A failed trust-root fetch is not cached, so the next call tries again. | |
| req-sigstore-core-verify-7 | No Graph Writes | Implemented | `verify_bundle` performs no graph reads or writes. | |
| req-sigstore-core-verify-8 | Consumers Migrated | Implemented | Once this helper is live, any pre-existing in-consumer verify modules are removed and their callers switched to `sigstore_core.verify.verify_bundle`. | Per-consumer migration steps live in each consumer plugin's own spec. |
| req-sigstore-core-verify-9 | TUF Cache In Run Scratch | Implemented | `verify_bundle` and `verify_dsse_bundle` require `run_context`, the calling run's `ctx`; anything else is a `TypeError`. The first trust-root fetch in a worker runs in a child interpreter whose environment carries that run's `ctx.scratch_env()` (HOME, TMPDIR and the XDG homes), so no TUF file is written outside the run's scratch and this process's environment is unchanged. | Plugin storage standard, tap#1760 (PS3). Breaking: callers (github-core, samsite) pass `run_context=ctx`. |

### DSSE Verify Helper

RID: `req-sigstore-core-dsse`

Status: `Implemented`

`sigstore_core.verify.verify_dsse_bundle` verifies a Sigstore bundle whose
content is a DSSE envelope (Sigstore bundle v0.3 `dsseEnvelope`; in practice an
in-toto Statement such as the CycloneDX SBOM attestations GitHub Actions
publishes) and returns the verified payload. It is the sibling of
`verify_bundle`: same module, same cached `Verifier`, same `GitHubWorkflowPolicy`
translation, same Rekor-proof fence, same never-raises contract.

```python
def verify_dsse_bundle(
    bundle_bytes: bytes,
    *,
    policy: VerificationPolicy,
    run_context: RunContext,
    expected_payload_type: str | None = "application/vnd.in-toto+json",
) -> DsseVerificationResult
```

There is no `body` argument: the signed content is the envelope payload.
`DsseVerificationResult` carries every field of `VerificationResult`
(`signature_verified`, `signed_by`, `signing_issuer`, `log_key_id`,
`rekor_log_url`, `rekor_log_index`, `integrated_time`, `entry_kind`,
`verified_at`, `failure_code`, `failure_detail`, `parsed_bundle`) plus:

| Field | Type | Meaning |
| --- | --- | --- |
| `build_signer_digest` | string | The cert's Build Signer Digest, when present (populated whenever the bundle parsed). |
| `payload_type` | string | The envelope `payloadType`. Empty unless `signature_verified` is `True`. |
| `payload` | bytes | The envelope payload bytes, as signed. Empty unless `signature_verified` is `True`. |

Verification is `sigstore-python`'s `Verifier.verify_dsse`: certificate chain to
the Fulcio root, SCT, policy, Rekor inclusion proof and checkpoint, signing-time
validity, the DSSE signature over PAE(payloadType, payload), and consistency of
the Rekor entry body (`dsse` v0.0.1 or `hashedrekord` v0.0.2) with the envelope.
`sigstore-python` does not validate `payloadType`; this function does.

Failure codes are those of `verify_bundle` plus two DSSE-specific tags:
`bundle_parse`, `no_dsse_envelope` (parsed, but a message-signature bundle: use
`verify_bundle`), `no_rekor_proof`, `policy_mismatch`, `cert_chain`,
`rekor_proof`, `signature`, `payload_type_mismatch`, `unexpected`. The policy is
checked against the signing certificate before the verifier runs so an identity
mismatch is always `policy_mismatch`; other `sigstore-python` failures, which
share one exception class, are classified from the message.

The function does not write to the graph and issues no network calls beyond the
TUF trust-root refresh inside `sigstore-python`, which keeps its files in the
calling run's scratch exactly as for `verify_bundle` (`req-sigstore-core-verify-9`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-dsse-1 | Canonical DSSE Function | Implemented | `sigstore_core.verify.verify_dsse_bundle` is the single entry point TAP plugins use to verify a DSSE-envelope Sigstore bundle; consumers never import `sigstore.*`. | |
| req-sigstore-core-dsse-2 | Three-State Result, Payload Only When Verified | Implemented | `signature_verified` is `True`, `False` or `None` (unparseable). `payload` and `payload_type` are populated only when it is `True`; an unverified payload is never returned. | |
| req-sigstore-core-dsse-3 | Never Raises On Verification Failure | Implemented | A parseable bundle that fails any check, including a tampered payload or an unexpected `sigstore-python` exception, yields `signature_verified=False`, not an exception. | |
| req-sigstore-core-dsse-4 | Failure Code Surfaced | Implemented | A failed verification populates `failure_code` from the vocabulary above and `failure_detail`. | |
| req-sigstore-core-dsse-5 | Rekor-Backed Only | Implemented | A bundle lacking a Rekor inclusion proof yields `signature_verified=False`, `failure_code="no_rekor_proof"`, without invoking the verifier. A bundle with no tlog entry at all does not parse (`bundle_parse`). | Same fence as `req-sigstore-core-verify-5`. |
| req-sigstore-core-dsse-6 | Policy Parity | Implemented | The same `GitHubWorkflowPolicy` descriptor and translation as `verify_bundle` applies: issuer, repository, and optionally workflow identity URI, ref and SHA; any mismatch is `policy_mismatch`. | `req-sigstore-core-policy`. |
| req-sigstore-core-dsse-7 | Payload Type Checked | Implemented | The envelope `payloadType` must equal `expected_payload_type` (default `application/vnd.in-toto+json`) after the signature verifies, else `payload_type_mismatch`; `None` disables the check. | `payloadType` is part of the signed PAE, so rewriting it in the bundle is a `signature` failure instead. |
| req-sigstore-core-dsse-8 | Log Metadata From A Real Bundle | Implemented | `rekor_log_index`, `log_key_id`, `integrated_time` and `entry_kind` are populated from a real DSSE bundle. | Covers the DSSE half of `req-sigstore-core-testing-backlog-6`. |
| req-sigstore-core-dsse-9 | Verifier Shared And Cached | Implemented | `verify_dsse_bundle` uses the same per-worker cached `Verifier` as `verify_bundle` (`req-sigstore-core-verify-6`). | |
| req-sigstore-core-dsse-10 | Real-Bundle Tests, Offline By Default | Implemented | Tests verify two real recorded GitHub attestation bundles (two different signer workflows) with the real `Verifier` built from a vendored public-good `trusted_root.json`, so negative cases (tampered payload, wrong repository, ref, SHA, issuer, identity, wrong `payloadType`, no Rekor proof) exercise real cryptography with no network. One live test using the production TUF trust root is skipped unless `SIGSTORE_CORE_LIVE=1`. | Fixtures carry a `SOURCE` note in the test module. The vendored root is a test fixture only; production verification always uses the TUF-delivered root. |
| req-sigstore-core-dsse-11 | TUF Cache In Run Scratch | Implemented | `verify_dsse_bundle` requires `run_context` and fetches the trust root exactly as `req-sigstore-core-verify-9` says. The live test checks that the TUF metadata and target cache landed under the run's `XDG_DATA_HOME` and `XDG_CACHE_HOME`. | |

### In-Toto Statement Helper

RID: `req-sigstore-core-statement`

Status: `Implemented`

`sigstore_core.statement.extract_predicate(payload, *, expected_subject_sha256,
expected_predicate_type)` takes the verified payload of a DSSE envelope and
settles the two questions a consumer must answer before using the attestation:
is it about the subject I expect, and is it the predicate kind I expect. It
returns a `StatementPredicate` whose `predicate` is the **exact bytes of the
`predicate` value inside the signed payload**.

That is the content-digest rule: a consumer that binds content by sha256 over
the predicate must hash what the signer signed. The helper walks only the
Statement's top-level keys and slices the predicate's span out of the payload;
it never parses-and-re-serialises the predicate, so whitespace, key order,
escapes and number spelling are preserved byte for byte. `predicate_sha256` is
the hex digest of those bytes.

Failure codes: `statement_parse` (not a UTF-8 JSON object, duplicate top-level
key, `subject` or `predicateType` unusable), `statement_type` (`_type` is not an
in-toto Statement v0.1 / v1), `subject_mismatch`, `predicate_type_mismatch`,
`predicate_missing`. The helper never raises, performs no signature work (call
it only on `verify_dsse_bundle` output), and makes no network or graph access.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-statement-1 | Exact Predicate Bytes | Implemented | On success `predicate` is a byte-for-byte slice of the payload (including non-ASCII, odd whitespace and non-object values), not a re-serialisation; `predicate_sha256` is its sha256. | Tested on synthetic payloads and on the real SBOM attestations. |
| req-sigstore-core-statement-2 | Subject Digest Checked | Implemented | At least one `subject[].digest.sha256` must equal the expected digest (case-insensitive, optional `sha256:` prefix); else `subject_mismatch`. | |
| req-sigstore-core-statement-3 | Predicate Type Checked | Implemented | `predicateType` must equal the expected value; else `predicate_type_mismatch`. | |
| req-sigstore-core-statement-4 | Never Raises, Fails Closed | Implemented | Malformed, non-UTF-8, non-object, trailing-data or duplicate-key payloads yield `ok=False` with a failure code and an empty `predicate`. | |
| req-sigstore-core-statement-5 | Pure | Implemented | The module imports nothing from `sigstore.*`, performs no network or graph access. | |

### Decompose Helper
----
RID: `req-sigstore-core-decompose`

Status: `Implemented`

`sigstore_core.decompose` exposes the canonical decomposition function that
turns a verified bundle into the four pieces of graph data the plugin owns: a
`rekor_log_entry` node, a `sigstore_ca` upsert, a `CERT_ISSUED_BY_CA` edge, and
an `ATTESTED_BY_LOG_ENTRY` edge.

Signature shape (v0; subject to refinement during implementation):

```python
def bundle_to_grift_fragment(
    result: VerificationResult,
    *,
    anchor_entity_id: str,
    policy: VerificationPolicy,
    dimensions: dict[str, str],
    signing_identity_entity_id: str | None = None,
) -> GriftFragment
```

`GriftFragment` is a typed object whose `entities` and `edges` lists slot into
the caller's GRIFT batch. The fragment contains:

- One `sigstore_ca` upsert (deduplicated on `ca_url`; v0 defaults to the
  public-good Fulcio instance when no other CA is detected).
- One `rekor_log_entry` node with the immutable transparency-log fields described under [Model Set](#model-set), populated from `result`.
- One `CERT_ISSUED_BY_CA` edge: `rekor_log_entry` -> `sigstore_ca`.
- One `ATTESTED_BY_LOG_ENTRY` edge: anchor entity -> `rekor_log_entry`, with verdict + policy attributes populated from `result` and `policy`.
- Zero or one `SIGNED_BY_IDENTITY` edge: `rekor_log_entry` -> identity entity. Emitted only when the caller passed a non-`None` `signing_identity_entity_id`. The helper performs no graph reads of its own to resolve this.

Behavior:

- The function refuses to operate on an unparseable bundle (`result.parsed_bundle is None`). The caller decides whether to skip this artifact or record a "no Rekor entry observed" state on the anchor node by some other means.
- The function emits the rekor_log_entry node and the `ATTESTED_BY_LOG_ENTRY` edge even when `result.signature_verified is False`. A failed verdict is still useful graph data (the bundle existed, the entry was logged, the policy rejected it for reason X); silently dropping it would violate the disclosure rule.
- The function does not fetch anything. All data is drawn from `result` and `policy`.
- Dimensions on emitted nodes and edges are the caller's responsibility; the
  helper applies the `dimensions` dict it was given. Plugin-owned static
  defaults (`sigstore.platform`, `sigstore.ca_kind`, `sigstore.log_kind`) are
  set on the models themselves and require no caller action.
- The helper does not write to the graph. The caller merges the returned
  fragment into its own GRIFT batch and submits via the normal collector path.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-decompose-1 | Returns Fragment | Implemented | `bundle_to_grift_fragment` returns a typed object the caller merges into its batch; the helper does not submit GRIFT itself. | |
| req-sigstore-core-decompose-2 | Documented Pieces | Implemented | The fragment contains the CA upsert, the log-entry node, `CERT_ISSUED_BY_CA`, `ATTESTED_BY_LOG_ENTRY`, and — when the caller supplies a resolved signing identity — both `SIGNED_BY_IDENTITY` (the verifier-walk edge, Rekor entry -> identity) and `REQUESTS_SIGSTORE_SIGNATURE` (the action edge, identity -> Fulcio CA), and (when the bundle carries a signing issuer) the hotlinked `IDENTITY_VOUCHED_BY_ISSUER`, and nothing else in v0. | The two identity edges share one precondition (a caller-supplied identity id); see the edge catalog. The oidc_issuer node itself is the caller's to ensure-exists (github_core-owned); the helper emits only the edge. |
| req-sigstore-core-decompose-3 | Unparseable Refused | Implemented | The helper raises if `result.parsed_bundle` is `None`. | Callers must check `verify_bundle` parsed successfully before decomposing. |
| req-sigstore-core-decompose-4 | No Network Calls | Implemented | The helper reads only `result`; it makes no outbound calls. | |
| req-sigstore-core-decompose-5 | Failed Verdicts Emitted | Implemented | The helper emits the Rekor entry node and the `ATTESTED_BY_LOG_ENTRY` edge with `signature_verified=False` when verification failed but the bundle parsed; it does not silently drop failed verdicts. | |

### Verification Policy Shape
----
RID: `req-sigstore-core-policy`

Status: `Implemented`

The `policy` argument to `verify_bundle` is a typed descriptor that names the
identity-shape the caller wants enforced. v0 ships one concrete policy class
because the only identity shape any current consumer signs against is
GitHub-Actions-signed artifacts; the descriptor shape leaves room for
additional policies later without changing `verify_bundle`'s signature.

V0 policy:

```python
@dataclass(frozen=True)
class GitHubWorkflowPolicy:
    oidc_issuer: str                            # e.g. "https://token.actions.githubusercontent.com"
    github_repository: str                      # e.g. "<owner>/<repo>"
    workflow_identity_uri: str | None = None    # exact SAN URI, e.g. "https://github.com/<owner>/<repo>/.github/workflows/<file>@refs/heads/main"
    workflow_ref: str | None = None             # e.g. "refs/heads/main" or "refs/tags/v1.2.3"
    workflow_sha: str | None = None             # commit SHA the workflow ran against (carried in the Fulcio cert; matches a `github_actions_run.head_sha`-style value on the github_core side)
    build_signer_digest: str | None = None      # Fulcio Build Signer Digest: the commit of the signing workflow FILE (the `@<sha>` of a reusable workflow's SAN)
```

`oidc_issuer` and `github_repository` are required (repo-level binding is the
weakest useful identity check). The optional fields tighten the check:

- `workflow_identity_uri` — verifies the exact workflow file + ref the cert's SAN must match. Strongest predicate.
- `workflow_ref` — verifies the Git ref the workflow ran on, independent of which workflow file.
- `workflow_sha` — verifies the commit SHA.
- `build_signer_digest` — verifies the Fulcio Build Signer Digest, the commit of the workflow file that signed. For a reusable workflow called from another commit it differs from `workflow_sha` (which is the triggering commit); pin this one to pin the signing workflow's code.

Callers supply whichever predicates they want enforced. Repo-only callers
keep the optional fields `None` and accept the weaker "some workflow in this
repo" verdict; demos that need "this specific workflow signed it" supply the
exact identity URI and the verdict tightens accordingly. The applied policy
predicates are recorded on the `ATTESTED_BY_LOG_ENTRY` edge attributes so the verdict
is interpretable later without re-running verification.

Internally `sigstore_core.verify` translates this into the equivalent
`sigstore.verify.policy.AllOf([...])` expression composed of `OIDCIssuer`,
`GitHubWorkflowRepository`, and (when supplied) `Identity`,
`GitHubWorkflowRef`, `GitHubWorkflowSHA` predicates. The translation is the
only place `sigstore-python`'s policy API appears in the public TAP-side
surface.

Future policy descriptors (e.g. `EmailIdentityPolicy(issuer, identity)`,
`GitLabWorkflowPolicy(...)`) are added in their own changes as new consumers
arrive. The v0 spec does not attempt to enumerate them.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-policy-1 | Typed Descriptor | Implemented | The `policy` argument is a typed dataclass, not a raw `sigstore-python` policy object. | Keeps `sigstore-python` out of consumer plugins' imports. |
| req-sigstore-core-policy-2 | GitHub Workflow Policy Shipped | Implemented | `GitHubWorkflowPolicy` is the one concrete policy in v0, with required `oidc_issuer` and `github_repository` plus optional `workflow_identity_uri`, `workflow_ref`, `workflow_sha` and `build_signer_digest` predicates (`build_signer_digest` is the Fulcio Build Signer Digest, the commit of the signing workflow file; it differs from `workflow_sha` for a reusable workflow called from another commit). | |
| req-sigstore-core-policy-3 | Applied Predicates Recorded | Implemented | The applied policy predicates are captured on the `ATTESTED_BY_LOG_ENTRY` edge attributes so a reader can tell which checks the verdict relied on. | Required: `policy_kind`, `policy_oidc_issuer`. Optional: repo, identity URI, ref, SHA. |
| req-sigstore-core-policy-4 | Open To Extension | Implemented | Adding a new policy descriptor does not require changing `verify_bundle`'s signature. | |

### Dimension Strategy
----
RID: `req-sigstore-core-dimensions`

Status: `Implemented`

Sigstore is treated as its own platform. The plugin uses flat,
Sigstore-specific dimensions:

| Key | Example | Applies To |
| --- | --- | --- |
| `sigstore.platform` | `public-good` | All `sigstore_core`-owned nodes and edges |
| `sigstore.ca_kind` | `fulcio` | `sigstore_ca` nodes |
| `sigstore.log_kind` | `rekor` | `rekor_log_entry` nodes |

Static model defaults set only the dimensions that are true for all instances
of a given type (e.g. every `rekor_log_entry` carries `sigstore.log_kind =
"rekor"`). `sigstore.platform` defaults to `public-good` in v0 because the
only CA and log we encounter are the Sigstore public-good instances; private
Sigstore deployments add their own platform-name values without a schema
change.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-dimensions-1 | Platform Dimension | Implemented | All `sigstore_core`-owned nodes and edges carry `sigstore.platform`. | Default `public-good` in v0. |
| req-sigstore-core-dimensions-2 | CA Kind Dimension | Implemented | `sigstore_ca` nodes carry `sigstore.ca_kind`. | Default `fulcio` in v0. |
| req-sigstore-core-dimensions-3 | Log Kind Dimension | Implemented | `rekor_log_entry` nodes carry `sigstore.log_kind`. | Default `rekor` in v0. |

### Plugin Python Dependency
----
RID: `req-sigstore-core-python-deps`

Status: `Implemented`

The `sigstore` Python library is owned by `sigstore_core` and declared in
`plugins/sigstore_core/pyproject.toml` via the root uv workspace pattern.
This follows the precedent github_core landed for `PyYAML` (the first proof
of `req-plugin-arch-python-deps`): plugin-local dependency metadata, root
uv workspace/member wiring, one resolved environment, no dependency entries
in `tap-plugin.toml`.

The root `pyproject.toml`'s previous `sigstore` dependency (carried over from
the pre-`sigstore_core` era) has been removed; the package is now declared by
the workspace member that actually uses it. `plugins/sigstore_core` is a
`[tool.uv.workspace]` member, so `uv sync --all-packages` resolves and
installs `sigstore` through the member, mirroring `plugins/github_core` and
`PyYAML`.

Consumer plugins (and the rest of the codebase) MUST import only from
`sigstore_core.*` and never from `sigstore.*` directly. This keeps
`sigstore-python`'s surface contained to a single plugin and lets future
shifts (e.g. swapping verifier libraries, sub-vendoring trust roots) happen
behind the canonical TAP-side API.

This is dependency ownership, not runtime isolation. The TAP Python
environment will contain the package when the plugin is installed; the
dependency is justified by and documented with `sigstore_core`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-python-deps-1 | Sigstore Approved | Implemented | `sigstore` is approved specifically for `sigstore_core`. | The plugin formalizes ownership of an existing TAP dependency. |
| req-sigstore-core-python-deps-2 | Plugin-Owned Declaration | Implemented | The `sigstore` dependency is declared in `plugins/sigstore_core/pyproject.toml`, registered through the root uv workspace (`members` entry), and not declared in the root `pyproject.toml` or in `tap-plugin.toml`. | Mirrors github_core's `PyYAML` pattern. |
| req-sigstore-core-python-deps-3 | Root Pyproject Cleaned | Implemented | The root `pyproject.toml`'s `sigstore` entry is removed; the dependency now flows through the workspace member that uses it. | Done when samsite became sigstore_core's first consumer, after github_core's workspace pattern reached main. |
| req-sigstore-core-python-deps-4 | No Direct Sigstore Imports In Consumers | Implemented | Consumer plugins import only from `sigstore_core.*`, not from `sigstore.*`. | Keeps the `sigstore-python` surface contained. |

### Verification Disclosure
----
RID: `req-sigstore-core-disclosure`

Status: `Implemented`

Per [[disclose-shortcuts-machine-readably]], the verification result the
plugin records must be machine-readable on the artifact itself rather than
implied by absence.

The decompose helper encodes verification status this way:

- `ATTESTED_BY_LOG_ENTRY.signature_verified` is the absolute verdict: `True` (verified
  end-to-end against the supplied policy) or `False` (parseable bundle that
  failed some check). The attribute is never `None` on an edge the plugin
  emits; unparseable bundles never produce an `ATTESTED_BY_LOG_ENTRY` edge.
- `ATTESTED_BY_LOG_ENTRY.verification_failure_code` and `verification_failure_detail`
  surface *why* a `False` verdict landed, in a machine-readable shape.
  Consumers MUST NOT rely on log scraping to surface failure modes.
- `ATTESTED_BY_LOG_ENTRY.policy_kind` + `policy_*` attributes record *which policy* the
  verdict relied on, so a reader can interpret "verified=True" without
  re-running verification.

Downstream panels and views that read this verdict MUST distinguish the four
meaningful states explicitly:

- signed entity has an `ATTESTED_BY_LOG_ENTRY` edge with `signature_verified=True` -> verified under the recorded policy
- signed entity has an `ATTESTED_BY_LOG_ENTRY` edge with `signature_verified=False` -> failed under the recorded policy (surface `failure_code`)
- signed entity has no `ATTESTED_BY_LOG_ENTRY` edge but the underlying source advertised a bundle -> not observed (parse failed, or upstream omitted the bundle entirely)
- signed entity has no `ATTESTED_BY_LOG_ENTRY` edge and the source advertised no bundle -> not applicable

Treating "no ATTESTED_BY_LOG_ENTRY edge" as silent success is the disclosure failure
mode this requirement exists to prevent.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-disclosure-1 | Absolute Fact On Edge | Implemented | `ATTESTED_BY_LOG_ENTRY.signature_verified` records the absolute verdict; consumers derive interpretation, do not store it. | |
| req-sigstore-core-disclosure-2 | No Implicit Success | Implemented | Absence of an `ATTESTED_BY_LOG_ENTRY` edge is "not observed" (or "not applicable"), not "verified." Consumer panels must surface this distinction explicitly. | |
| req-sigstore-core-disclosure-3 | Failure Reason Machine-Readable | Implemented | A `False` verdict carries `verification_failure_code` and `verification_failure_detail` on the edge so consumers can branch on the failure mode. | |
| req-sigstore-core-disclosure-4 | Applied Policy On Edge | Implemented | The applied policy descriptor is recorded on the edge attributes so the verdict is interpretable later. | |

### Live-Bundle Verification Testing (Backlog)
----
RID: `req-sigstore-core-testing-backlog`

Status: `Backlog`

v0 ships **hermetic unit tests only**. The set of behaviors exercised at v0 ship is intentionally limited to what can be tested without touching the network, without reaching into another plugin's artifacts, and without publishing anything to the public-good Rekor log:

- `verify_bundle` returns `signature_verified=None, failure_code="bundle_parse"` when fed garbage bytes — exercised against a literal `b"not a bundle"` fixture.
- `GitHubWorkflowPolicy` constructs cleanly with required fields, and with each combination of optional predicates.
- `_classify_failure` maps representative exception class names to the documented v0 failure codes.
- `bundle_to_grift_fragment` produces the documented 4-piece (no caller identity) and 5-piece (with caller identity) fragment shapes, with deterministic UUIDv5 IDs, dimension propagation, and failed-verdict edges still emitted. These tests synthesize a `VerificationResult` directly; the `parsed_bundle` field is a sentinel object the helper does not introspect.

Three behaviors require a real Rekor-backed Sigstore bundle to test end-to-end and are **deferred to the live-integration test harness** (`req-tap-test-live-integration-backlog` in `specs/spec-tap-testing.md`):

1. **Happy-path verification** — `verify_bundle` returning `signature_verified=True` against a real bundle whose Fulcio cert, signature, Rekor inclusion proof, and policy all match. This is the load-bearing assertion that the helper actually works; v0 cannot prove it without reaching across to another plugin's published artifacts (which would violate `req-tap-test-hermetic-plugins`) or publishing TAP-owned entries to the public-good Rekor log (which leaves permanent records and isn't appropriate for routine testing).
2. **Policy-mismatch verification** — `verify_bundle` returning `signature_verified=False, failure_code="policy_mismatch"` against a real bundle with a wrong-repo or wrong-identity policy. Requires the same real bundle as the happy path.
3. **`no_rekor_proof` enforcement** — `verify_bundle` returning `signature_verified=False, failure_code="no_rekor_proof"` against a parseable bundle that lacks a Rekor inclusion proof (e.g. an RFC3161 timestamp-only bundle). Requires either an RFC3161-shaped bundle in hand or synthetic-bundle construction; both are deferred.
4. **Log-metadata extraction** — `verify_bundle` populating `rekor_log_index`, `log_key_id`, `integrated_time`, and `entry_kind` from a real bundle (these form the `rekor_log_entry` natural key, so blank extraction silently collides every entry into one). The harness MUST assert these populate, not just that `signature_verified=True`. **2026-05-28 finding:** a manual real-bundle check (against `samsite.unified-systems.com`) found `_extract_log_data`/`_has_rekor_proof` were reading the pre-4.x `bundle.log_entry.log_index` shape; sigstore-python 4.x moves these onto `bundle.log_entry._inner`. The hermetic unit tests passed throughout because their mocks lacked `_inner` and hit the fallback path — exactly the gap this harness closes. Fixed via the `_log_entry_inner` containment helper in `verify.py`; verified live (`signature_verified=True`, `log_index=1635734195`).

Until the live-integration harness exists, any developer who wants to validate the happy path locally can:

- Mark a workflow-machine-local test as `@pytest.mark.live_fetch` (already configured to skip by default in the root `pyproject.toml`).
- Vendor a real Sigstore bundle into `plugins/sigstore_core/tests/fixtures/` **only** with a sibling `SOURCE` note documenting which artifact it was lifted from, when, and under which license — this counts as an explicit vendor of a third-party artifact, not a coincidental cross-plugin dependency.

The right long-term shape is the harness, not vendored fixtures. Vendoring is the fallback; it shouldn't be the v0 plan.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-testing-backlog-1 | Hermetic Tests Shipped | Implemented | v0 ships hermetic unit tests for bundle_parse, dataclass shape, _classify_failure, and the full decompose surface (with mocked VerificationResult). | |
| req-sigstore-core-testing-backlog-2 | Happy Path Deferred | Backlog | Happy-path `verify_bundle` validation against a real Rekor-backed bundle waits for `req-tap-test-live-integration-backlog`. | |
| req-sigstore-core-testing-backlog-3 | Policy Mismatch Deferred | Backlog | Policy-mismatch verification against a real bundle waits for the same harness. | |
| req-sigstore-core-testing-backlog-4 | no_rekor_proof Deferred | Backlog | RFC3161-only or otherwise-no-proof bundle verification waits for the harness or a vendored fixture with a `SOURCE` note. | |
| req-sigstore-core-testing-backlog-6 | Log-Metadata Extraction Asserted | Backlog | The harness asserts `verify_bundle` populates `rekor_log_index`, `log_key_id`, `integrated_time`, `entry_kind` from a real bundle — the `rekor_log_entry` natural key. | Mock-based hermetic tests cannot catch upstream shape drift here (see the 2026-05-28 `_inner` finding); only a real bundle does. |
| req-sigstore-core-testing-backlog-5 | No Coincidental Cross-Plugin | Implemented | v0 tests do not reach into any other plugin's `grift/`, `static/`, `tests/fixtures/`, or `.well-known/` artifacts, per `req-tap-test-hermetic-plugins`. | |

### v0 Non-Goals
----
RID: `req-sigstore-core-nongoals`

Status: `Implemented`

Out of scope for v0:

- RFC3161 timestamp-only bundles (Sigstore bundles that carry a signed
  timestamp instead of a Rekor inclusion proof). v0 explicitly rejects these
  with `failure_code="no_rekor_proof"`. Supporting timestamp-only verification
  is a v1 candidate.
- A dedicated `sigstore_verification` node type for multi-policy / full-history
  verification observations. v0 keeps the verdict as `ATTESTED_BY_LOG_ENTRY` edge
  attributes; one verdict per `(signed entity, rekor_log_entry)` pair. If a
  later consumer needs to record multiple verdicts (different policies,
  re-verification history) for the same pair, the right shape is a dedicated
  observation node, lifted under its own requirement.
- Live Rekor pulling. Querying `rekor.sigstore.dev` independently for a digest
  or log index is the natural v1 collector candidate; v0 trusts the inclusion
  proof shipped in the bundle.
- An `oidc_issuer` node. The OIDC issuer URL is captured as a string field on
  `rekor_log_entry.signing_identity_issuer`; lifting it to its own node and
  adding an `IDENTITY_VOUCHED_BY_ISSUER` edge from `rekor_log_entry` is near-soon
  work for a follow-up pass.
- `rekor_log_checkpoint` nodes. The checkpoint fields are captured on the entry
  in v0; if the demo or a later consumer wants checkpoint sharing visible as
  its own node, that is a v1 addition.
- Witness/cosigning consensus checks. Cross-referencing entries against
  witness signatures is v1+ work.
- Consistency proofs. Re-verifying historical entries against fresh Rekor log
  state is v1+ work.
- Private Fulcio or alternate transparency log instances beyond the schema's
  ability to represent them via `ca_kind` and `rekor_log_url`. The plugin's
  models accommodate them; v0 does not exercise that path.
- intoto / DSSE attestation statement *modeling*. DSSE verification and reading
  the Statement's predicate bytes are in scope (`req-sigstore-core-dsse`,
  `req-sigstore-core-statement`); lifting attestation statements to their own
  graph node type is a future plugin or future expansion of this one.
  `entry_kind` distinguishes the shape on the entry.
- Producing signatures. TAP verifies and decomposes; it never signs anything.
- Running a collector of any kind. `sigstore_core` is a library plugin in v0;
  any collector that arrives later does so under its own requirement.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-sigstore-core-nongoals-1 | RFC3161 Bundles Deferred | Implemented | v0 rejects timestamp-only bundles with `failure_code="no_rekor_proof"`. | Honest demo fence. |
| req-sigstore-core-nongoals-2 | Dedicated Verification Node Deferred | Implemented | v0 keeps verdict on the `ATTESTED_BY_LOG_ENTRY` edge; a `sigstore_verification` node is a v1 candidate for multi-policy / re-verification history. | |
| req-sigstore-core-nongoals-3 | Live Rekor Deferred | Implemented | v0 does not query Rekor over the network. | |
| req-sigstore-core-nongoals-4 | OIDC Issuer Node Shipped | Implemented | No longer deferred: the OIDC issuer is a real node (`oidc_issuer`, github_core-owned) and `rekor_log_entry —IDENTITY_VOUCHED_BY_ISSUER→ oidc_issuer` is hotlink-backed. `signing_identity_issuer` remains on the entry as the authoritative field the hotlink mirrors. | Shipped 2026-05-29 (OIDC-anchor build); converges with the AWS federation path on one issuer node. |
| req-sigstore-core-nongoals-5 | Checkpoint Node Deferred | Implemented | v0 captures checkpoint fields on the entry, not as their own node. | |
| req-sigstore-core-nongoals-6 | Attestation Models Deferred | Implemented | v0 does not lift intoto / DSSE statements to their own node types. DSSE verification and predicate extraction are shipped (`req-sigstore-core-dsse`). | |
| req-sigstore-core-nongoals-7 | No Signing | Implemented | The plugin never produces a Sigstore signature. | |
| req-sigstore-core-nongoals-8 | No Collector | Implemented | No `tap_cares` collector is registered in v0. | |

## Status Vocabulary

Standard TAP states: `Proposed`, `Approved for Development`, `In Development`,
`Implemented`, `Verified`, `Refactoring`, `Deprecating`, `Deprecated`,
`Backlog`.
