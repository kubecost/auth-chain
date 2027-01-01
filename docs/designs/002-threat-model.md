# ADR-002: AuthChain Threat Model

**Status:** Proposed
**Date:** 2026-12-17
**Deciders:** AuthChain Maintainers

## Context

[ADR-001](001-chained-certificate-identity.md) decides the AuthChain protocol: a chain of X.509 certificates minted by the agent, verified against a ledger of public material, with hard signals that halt a chain the moment the protocol proves a copy exists. That document names the signals and the states. It does not say who attacks the design, from where, with what, and what each attack is worth to them.

This document is the threat model for the design as decided. It lists every attack the maintainers could think of against the client, the bootstrap, the network, the API edge, the chainauth service, the ledger, the private CA, the release pipeline and the humans in the loop. Each threat has an identifier, a target, a blast radius, a silence (how long it runs before a hard signal fires with no human looking), a cost to the attacker and a severity, followed by what the attacker does, gets and needs, how the design detects or prevents it, and what remains.

The model is written to be argued with. Severity is a judgement over three axes that are stated for every row, so a reader who disagrees with a rank can point to the axis they would score differently. Several threats are ranked on the consequence of a single permissive code path rather than on the design intent; those are marked "must be implemented" and are requirements on the implementation, not observations about it.

## Requirements

### Goals

- Enumerate every trust boundary in the decided design and every attacker position against it, so that no component is implicitly trusted.
- Rank threats on stated axes (blast radius, silence, cost) so the ranking can be contested row by row.
- Tie each threat to the hard or soft signal that detects it, or state plainly that nothing in the protocol does.
- Turn every "must be implemented" mitigation into a requirement the implementation and its tests are held to.
- Name the residual risk after mitigation for every threat, including the ones the design accepts.
- Produce the open items the next design artifacts (the chainauth service API, the agent library, the verifier, per-tenant policy) must address.

### Non-Goals

- **Threats to the metrics data itself.** What an agent posts, and what an attacker could learn or alter in it once authenticated, is the API's threat model. This document stops at identity.
- **Threats to the identity providers.** A phished single sign-on session or a stolen platform token is treated as a given input; defending the identity provider is its owner's business.
- **Physical and personnel security.** Host administrators, insiders and operators appear as attacker profiles with the access their role grants; how they are vetted is out of scope.
- **Likelihood estimates.** Severity ranks consequence against cost. The one exception is T04, the cryptanalytic break, which is marked low likelihood because every other Critical row is reachable today.

### User Stories

#### Review the design as a security engineer

As a **security reviewer**, I want every attacker position and every trust boundary written down with the attacks pinned to them, so that I can check the design for a position the maintainers did not consider rather than re-deriving the surface myself.

#### Plan the implementation

As an **implementer**, I want the "must be implemented" rows and the open items collected in one place, so that the verifier, the library and the service API carry those requirements and their tests from the first commit.

#### Decide a tenant's policy

As a **tenant security owner**, I want to see which threats a per-tenant option closes (approval for `ACTIVATE` from a new network, two-person un-halt, queue on by default for a new workload identity), so that I can set the options with the trade-off in front of me.

#### Explain a halt

As an **operator** looking at a halted chain, I want the threat identifiers in the finding to lead to a description of what the attacker did, what they got and what to do, so that I choose the right un-halt: resume as recorded (keep the head the ledger holds) or void the disputed generation (roll the head back to the fork's parent).

## Decision

Adopt the ranked register below as the threat model of record for AuthChain, with four rules about how it is used.

- **The register is the source for threat identifiers.** Findings, soft-signal descriptions and future design documents cite T01 to T31 by number. Numbers are stable: a threat that is withdrawn keeps its number and is marked as such.
- **"Must be implemented" rows are requirements.** T08, T09, T22 and T23 are ranked on what happens if one code path trusts the certificate or the request. Each row's detail entry names the test the implementation must pass before the row can be re-ranked.
- **Open items feed the next artifacts.** The items listed at the end of Implementation are inputs to the chainauth service API design, the agent library, the verifier and per-tenant policy. They are not optional hardening.
- **The model is re-ranked when the design changes.** Every change to ADR-001 that touches a boundary or a signal re-opens the rows that cite it. The change log records each re-rank.

## First Principles

In priority order, consistent with ADR-001.

1. **The protocol detects copies; heuristics only add context.** A threat whose detection rests on a hard signal is bounded by rotation or staleness. A threat whose detection rests only on soft signals is ranked as if undetected.
2. **Assume the breach of any one component.** Every boundary in the surface diagram is scored on what falls when it alone is compromised. No boundary is trusted for being "internal".
3. **Blast radius before cleverness.** A simple attack that takes every tenant outranks an elaborate one that takes one agent for minutes.
4. **Count the humans.** Approvers, operators and issuers are components with attack surface. A design that puts a human in the loop has to rank the human.
5. **Rank the code path, not the intent.** Where the design is sound only if every code path honors it, rank the consequence of the one that does not.
6. **Name what remains.** Every row ends with a residual, including "accepted".

## Implementation

### Terms used from ADR-001

Enough of each term to read this document without leaving it. ADR-001 has the full definitions.

| Term | Meaning here |
|---|---|
| Chain, block, head | An agent's identity is a chain of X.509 certificates (blocks); each block is signed by the one before it and carries that block's hash in a Previous Block extension; the head is the newest, whose key signs requests |
| Generation, fork | A head and its twin at one sequence number; a fork is two different children minted from one parent, which proves two parties hold the parent key |
| Genesis | Block #0, minted by the bootstrap tier |
| Recovery twin | A second child minted with every head; its key is the one key on disk; its only legal move is `ACTIVATE` |
| `EXTEND`, `ACTIVATE` | The agent registers the next head and twin; the agent makes its twin the head after a restart |
| SAN | Subject Alternative Name, the certificate field carrying the chain's SPIFFE ID, identical on every block |
| `Chain-Sig` | A per-request header signed by the head key over method, path, body hash, host, time and nonce |
| Origin, `token_fp` | A certificate extension naming how the chain started and who issued and approved it; `token_fp` is the fingerprint of the bootstrap credential |
| chainauth | The service that owns the ledger and serves genesis, `EXTEND`, `ACTIVATE` and verify |
| Retired, void | A head replaced by the next head; a twin whose generation has passed, or any block an operator voided. Either on the wire is H2 |
| `halted`, `held`, `stale`, `pending` | Chain statuses: refuses every call until a human un-halts; serves requests but `EXTEND` and `ACTIVATE` need approval (quarantine); no `EXTEND` for 72 hours, notify only; awaiting approval, serves no ordinary request |
| Un-halt | A human's two choices after a halt: resume as recorded (keep the head the ledger holds) or void the disputed generation (roll the head back to the fork's parent, so the owner re-extends from its memory key or twin) |
| Approval queue | Where a `pending` chain waits for a human in the tenant to approve it; approver and time are then written into Origin |
| Hard signal | The protocol proves a copy exists; the chain halts. H1 a second child of one parent (fork); H2 a retired or void certificate on the wire; H3 the old head speaks after `ACTIVATE`; H5 a repeated nonce; H6 an `EXTEND` child's SAN or Origin differs from the record; H7 a genesis for an identity that already has a live chain. There is no H4 |
| Soft signal | Context, not proof; alert or quarantine. S1 `ACTIVATE` from a new location after silence; S2 more than three `ACTIVATE`s in a day; S3 requests faster than the agent's cadence; S4 abnormal payload; S5 requests at unusual hours; S6 many 401s; S7 two `ACTIVATE`s for one generation from different hosts; S8 one enrollment token minting at an unusual rate; S9 no `EXTEND` for 72 hours (stale); S10 `ACTIVATE` within two minutes of a request on the current head; S11 a pending twin used for anything but `ACTIVATE` |
| Rotation, validity, staleness | Nine minutes between `EXTEND`s; eleven minutes before a certificate expires for ordinary requests; 72 hours without `EXTEND` before a chain is stale |
| Tier | How the chain was bootstrapped: single sign-on (high, auto-approved), workload identity (medium, approval optional per tenant), enrollment token (low, approval mandatory) |
| Vendor, Customer | The organization that runs chainauth, the APIs, the ledger and the release pipeline; the organization that runs the agent host and holds its bootstrap credentials |

### Scope and assets

What an attacker wants:

- **A1 Act as an agent.** Post metrics, or whatever the API accepts, as an existing tenant/agent identity. For minutes, for days, or forever.
- **A2 Create agents.** Mint new identities inside a tenant that the API will trust.
- **A3 Rewrite history.** Change what the ledger says happened, so a fork or halt disappears or a forged chain looks approved.
- **A4 Stand in the middle.** Read or alter agent traffic, suppress acknowledgements, forge the server.
- **A5 Deny service.** Stop honest agents from authenticating, one at a time or all at once.
- **A6 Learn things.** Who runs what where, which humans issued and approved it, when agents are active.

### Attack surface

![Attack surface](images/threat_surface.svg)

Every trust boundary in the decided design, with the threat identifiers pinned to the component they attack. Chip color is severity.

| Boundary | Holds | Owner |
|---|---|---|
| Agent process memory | Head private key (ML-DSA-65), head certificate | Customer |
| Agent disk | Recovery twin key (0600), twin and retired certificates, chain metadata; on the token tier, the handed-over genesis block and its key until the first `EXTEND` | Customer |
| Network | TLS 1.3 to the APIs and to chainauth; the API to chainauth hop | Shared |
| API edge and middleware | mTLS termination, `Chain-Sig` check, verify call, request context | Vendor |
| chainauth service | Genesis, `EXTEND`, `ACTIVATE`, verify, halt, un-halt, approval queue, intrusion detection | Vendor |
| Postgres ledger | Every certificate within the retention window and its state, chain records, nonces, event log | Vendor |
| Private ML-DSA CA | Server certificate root, pinned in the agent library | Vendor |
| Release pipeline | The agent library and binaries, including the pinned root | Vendor |
| Bootstrap credentials | Enrollment token in CI/CD or with an operator; single sign-on session; workload identity token | Customer, identity provider, platform |
| Humans | Approvers, operators who halt and un-halt, issuers | Customer and vendor |

### Attacker profiles

- **Outsider**: a public position on the internet, no secrets.
- **Network observer**: on the path (ISP, corporate proxy, compromised router); with a TLS-terminating proxy, sees plaintext.
- **Co-tenant**: on the agent's host or cluster without root.
- **Host administrator**: root on the agent's host.
- **Cloud or cluster operator**: can read volumes, snapshots and secrets.
- **Insider**: at the vendor, with production or database access.
- **Customer operator**: holds the enrollment token or an approver seat.
- **Supply-chain attacker**: can change what is shipped.
- **Cryptanalytic attacker**: holds a break of ML-DSA-65 or SHA-384.

### How threats are ranked

![Ranking matrix](images/threat_matrix.svg)

Each threat is scored on three axes. The rank is a judgement over the three, written out in the register so it can be argued with.

- **Blast radius.** What falls: every tenant; one tenant; one agent for as long as the attacker likes; one agent for up to 72 hours (the staleness window); one agent for up to 11 minutes (certificate validity); or no impersonation at all (availability or information only).
- **Silence.** How long the attack runs before a hard signal fires without any human looking: indefinitely, hours, minutes, or at once.
- **Cost to the attacker.** What they must already have: a public or remote position only; a position on the network path; one file or secret; root on a host or control of a service; or a break of ML-DSA-65 or SHA-384.

Severity bands:

- **Critical**: every tenant falls, silently.
- **High**: one tenant or one agent falls for days or indefinitely, or the integrity of the ledger is at stake.
- **Medium**: one agent falls for minutes, or a whole class of agents is denied service, or a required mitigation is one bug away from failing.
- **Low**: the result is information, noise, or a halt the attacker cannot profit from.

In the matrix, blast radius runs down the side from "every tenant" to "no impersonation" and silence runs across the top from "at once" to "indefinite", so threats drift up and right as mitigations fail. T08, T09, T22 and T23 sit in "indefinite" because a single permissive code path puts them there; they are ranked on that, not on the design intent. T10 and T16 are placed for the common case, the owner coming back; if the owner's process never returns both move to "one agent, indefinitely", and retiring the chain on decommission is what closes that.

### Ranked threat register

"Must be implemented" in the Severity column marks a threat the design closes only if every code path honors one rule; the row is ranked on the path that does not, and its detail entry names the test that proves the rule holds.

| ID | Threat | Target | Blast radius | Silence | Cost to attacker | Severity |
|---|---|---|---|---|---|---|
| T01 | chainauth service compromise | Server | Every tenant | Indefinite | Control of the service, its deploy pipeline or admin credentials | **Critical** |
| T02 | Supply-chain compromise of the agent library or binary | Client | Every tenant | Indefinite | Control of the release pipeline or a dependency | **Critical** |
| T03 | Direct write access to the Postgres ledger | Server | Every tenant | Indefinite | Database credentials, SQL injection, or an insider | **Critical** |
| T04 | Cryptanalytic break of ML-DSA-65 or SHA-384 | Both | Every tenant, from public material | Indefinite | A break of a NIST level-3 primitive | **Critical** (low likelihood) |
| T05 | Full compromise of an agent host | Client | One agent, indefinitely | Indefinite; only soft signals | Root or persistent code execution on the host | High |
| T06 | Compromise of the private ML-DSA CA | Server | Every agent's traffic (read, drop, delay); no impersonation | Indefinite | The CA signing key | High |
| T07 | Middleware bypass: an unprotected endpoint, a legacy static-token path, or a verify cache longer than a rotation | Server | One API, every tenant on it | Indefinite | Public position plus one forgotten route or a stolen legacy token | High |
| T08 | Field smuggling in a minted child (SAN, Origin, validity, algorithm) | Protocol | One agent becomes any agent, or a stolen key lives longer | Indefinite if the verifier trusts the certificate | A head key plus a verifier that reads fields from the certificate instead of the chain record | High (mitigated by H6; must be implemented) |
| T09 | Confused deputy: the API takes the tenant from the request instead of from verify | Server | Cross-tenant writes by any valid agent | Indefinite | One valid agent in any tenant | High (must be implemented) |
| T10 | Recovery twin stolen from a sleeping or offline host | Client | One agent, up to 72 h; indefinitely if the owner never returns | Hours; S1 at once if the location is new | Read access to the agent's disk, a backup or a snapshot | High |
| T11 | Enrollment token stolen from CI/CD or an operator | Bootstrap | New identities in one tenant; the approval queue is the only gate | Until an approver looks | One CI/CD secret | High |
| T12 | Single sign-on session or identity provider compromise | Bootstrap | A new auto-approved chain in a human's name | Indefinite unless the human is told | A phished session or a stolen refresh token | High |
| T13 | Approver compromise or rubber-stamp approval | Humans | Every queued chain in one tenant | Indefinite | An approver's seat, or an approver who bulk-approves without reading | High |
| T14 | Operator compromise: halt as denial, un-halt the wrong side, void the honest generation | Humans | One tenant's chains | Indefinite | An operator's seat | High |
| T15 | Forged verify replies on the API to chainauth hop | Server | One API, every tenant on it | Indefinite | Position inside the service network | High |
| T16 | Head key read from process memory | Client | One agent, at most 11 min per read; indefinitely if the owner never returns | Minutes; H1 or H2 at the next rotation | A memory read: core dump, swap, debugger, container escape to `/proc` | Medium |
| T17 | Cloned identity: a genesis block or twin baked into an image or copied to a second host | Client | Fork storms on one tenant; real forks hidden in the noise | At once (H1), but as noise | None; an operator mistake | Medium |
| T18 | Workload identity token theft | Bootstrap | New medium-tier chains, queued only if the tenant says so | Until an approver looks, or indefinite | The platform token (mounted into the wrong pod, metadata SSRF) | Medium |
| T19 | Genesis hand-off interception on the token tier | Bootstrap | One agent, until its first `EXTEND` | Until the honest agent starts | Read access to the install-time secret | Medium |
| T20 | Agent-id collision: a genesis for an id that already has a live chain | Bootstrap | One honest agent halted until a human looks | At once (H7) | Any genesis right in the tenant | Medium |
| T21 | Backup restore revival | Server | Halts undone, retired heads live again, nonces forgotten | Until the restore procedure runs | A restore event; no attacker needed | Medium |
| T22 | Algorithm downgrade in a child via the algorithm identifier | Protocol | One chain continues on a weaker scheme | Indefinite if accepted | A head key plus a permissive verifier | Medium (must be implemented) |
| T23 | `Chain-Sig` canonicalization gaps: body re-encoding, path normalization, host header | Protocol | Tampered requests accepted on one API | Indefinite | On-path position behind a re-encoding proxy, or a crafted request | Medium (must be implemented) |
| T24 | chainauth unavailable for more than 11 minutes | Server | Every agent stops posting | n/a | Outage or flood; no secret needed | Medium |
| T25 | Per-agent network denial until stale | Client | One agent stale after 72 h; a human must act | n/a | Block one agent's path for three days | Medium |
| T26 | Replay-induced halt | Protocol | One chain halted by H5 | At once; it is the alarm | A TLS-terminating position that sees `Chain-Sig` | Low |
| T27 | Ledger read: dump, replica or backup leak | Server | Reconnaissance and PII; no impersonation | n/a | Read access to a backup | Low |
| T28 | PII in Origin shown to every TLS terminator and log | Protocol | Issuer and approver names disclosed | n/a | A log or a proxy | Low |
| T29 | Weak client randomness | Client | Nonce repeats halt the owner's own chain; key quality | At once (H5) | Entropy-starved container or cloned VM | Low |
| T30 | Client clock manipulation | Client | Rejected requests; longer validity if the server does not check | n/a | NTP spoofing on the agent's network | Low |
| T31 | Enumeration and 401 noise | Server | Nothing without a key | n/a | Public position | Low |

### What a stolen key buys

![Theft timelines](images/threat_timeline.svg)

The two credential thefts the design is built around, as timelines. T10 is the recovery twin copied from a sleeping laptop: the thief's window is the owner's silence, at most 72 hours, and the moment the owner's process speaks the chain halts with both sides in the finding. T16 is the head key read from process memory: at most 9 minutes of silent use before the owner's next rotation, 11 before the certificate itself expires, after which the thief's copy is a retired certificate or a fork. Both bounds assume the owner comes back. If the owner's process never returns, a thief who keeps extending never goes stale and only the soft signals watch; retiring the chain when the agent is decommissioned closes that case and makes any later use H2.

### Threats in detail

Each entry: what the attacker does, what they get, what they need, how the design detects or prevents it, and what remains.

#### Critical

**T01 chainauth service compromise**

- *Does:* gains code execution on the service, poisons a deploy, or steals admin credentials.
- *Gets:* can mark any certificate as head, approve any chain, un-halt anything, insert blocks signed by keys they hold. Every API asks this service "is this the head?" and gets yes. A1 to A5 fall for every tenant.
- *Needs:* control of the service, its pipeline or its admin credentials.
- *Detection and mitigation:* nil inside the protocol, which trusts this service. The chain itself is checkable from outside: an independent audit job over a read replica verifies every block's issuer signature and Previous Block hash against the block before it, and matches every genesis against the identity provider, approval and token-minting logs its Origin claims. An append-only audit log of state changes (head, pending, retired, void, halted, approved) ships off the service's own host.
- *Residual:* between audits the attacker operates freely; the audit must run often and alert on its own channel.

**T02 Supply-chain compromise of the agent library or binary**

- *Does:* ships a malicious release of the agent library, the agent, or a dependency.
- *Gets:* the library holds the head key in memory at every rotation and can sign anything with it, forward it, or sign attacker requests alongside the agent's own without ever forking. The pinned CA root can be swapped in the same release. Every tenant that upgrades falls, with only soft signals (S3, S4) to notice.
- *Needs:* control of the release pipeline, a signing key, or a dependency.
- *Detection and mitigation:* cryptography stays in the Go standard library, removing the largest third-party surface. Signed and reproducible builds, two humans on every release, a pinned root that changes only through a signed rollover.
- *Residual:* the customer trusts the vendor's binaries; this is the one threat the protocol cannot see.

**T03 Direct write access to the Postgres ledger**

- *Does:* writes to the ledger with database credentials, SQL injection in the service, or as an insider.
- *Gets:* the reach of T01 without touching service code: flip states, void the honest side of a fork, delete retired certificates so H2 goes blind, insert chains.
- *Needs:* database write access.
- *Detection and mitigation:* the same external chain audit as T01; database audit logging; the event log, which only ever grows, reconciled against the certificate table, so a certificate that vanishes before its retention window is an alarm. The service is the only principal with write access; no shared DBA accounts in production; retention is enforced by a partition-drop job that runs on schedule and nothing else deletes.
- *Residual:* an insider with both database and audit-log access.

**T04 Cryptanalytic break of ML-DSA-65 or SHA-384**

- *Does:* forges signatures or finds hash collisions.
- *Gets:* with a forgery, the ledger's public material is enough to act as any agent: forge a `Chain-Sig` under the head's public key, or mint a child under the head's key. With a SHA-384 collision two blocks could share a Previous Block hash. Everything, from public data, silently.
- *Needs:* a break of a NIST security-level-3 primitive, the strength class both algorithms sit in. Remote today.
- *Detection and mitigation:* agility. Each block carries its algorithm identifier, a child may use a different scheme from its parent, SLH-DSA is the recorded fallback.
- *Residual:* a migration needs every agent to upgrade within the staleness window, and T22 must be in place so agility cannot be turned against the design.

#### High

**T05 Full compromise of an agent host**

- *Does:* gets root, or persistent code execution as the agent's user.
- *Gets:* reads the head key at every rotation, or simply drives the honest process: their requests ride the owner's fresh keys, there is never a second child, the hard signals stay quiet. One agent, forever.
- *Needs:* root or persistence on the host.
- *Detection and mitigation:* this is the floor any credential scheme shares. The design bounds the damage to one identity (no shared token), limits it to what an agent can do (post metrics), and watches behavior (S3 cadence, S4 payload shape, S5 hours).
- *Residual:* accepted. Keep agent authority narrow on the API side so an owned agent is worth little.

**T06 Compromise of the private ML-DSA CA**

- *Does:* issues a server certificate the pinned root accepts and stands in the middle of every agent routed through them.
- *Gets:* reads metrics; drops or delays `EXTEND` acknowledgements to keep an agent on an old head; drops `ACTIVATE`. Cannot sign as a client, so no impersonation; nonce and host binding stop replay of what they see.
- *Needs:* the CA signing key.
- *Detection and mitigation:* no certificate transparency for a private CA, so the library logs the server certificate fingerprint on change and the service publishes the expected one. CA tooling and root rotation are out of scope for ADR-001; they must not stay out of scope for the project.
- *Residual:* without a rotation story a CA compromise has no remedy except shipping new binaries.

**T07 Middleware bypass**

- *Does:* finds an endpoint added without the middleware; uses a legacy static-token path kept "for the transition" that an old leaked token still opens; or exploits a verify result cached in the API longer than a rotation, so a retired head is still accepted locally and H2 never fires because chainauth was never asked.
- *Gets:* one API, every tenant on it. The legacy path makes the whole project moot on that API.
- *Needs:* a public position and the forgotten route, or a stolen legacy token.
- *Detection and mitigation:* deny-by-default routing in every API; a conformance test that walks the route table; a dated end to any dual-auth period; a verify cache bounded to seconds and keyed by certificate hash so a retired certificate misses.
- *Residual:* organizational: someone has to own the route table.

**T08 Field smuggling in a minted child**

- *Does:* with a head key (T16, T10) mints a child whose fields the verifier should not accept: a different SAN, an Origin that claims an approver, a validity of a year, a weaker algorithm (T22).
- *Gets:* a hop to another agent or tenant, self-approval, or a stolen key that stays useful past the rotation.
- *Needs:* a head key plus a verifier that reads identity or policy from the certificate.
- *Detection and mitigation:* the verifier never reads identity or policy from the certificate. It compares SAN, Chain and Origin byte for byte with the chain record (H6), enforces `seq == head_seq + 1`, and bounds validity and algorithm by policy. This must hold on every code path, including `ACTIVATE` and the twin. **Required test:** a fixture set of children with each field altered in turn, submitted through `EXTEND` and `ACTIVATE`, every one refused with H6 or a policy error.
- *Residual:* none if implemented; catastrophic if a single path trusts the certificate, which is why it is ranked High.

**T09 Confused deputy in the API**

- *Does:* a handler takes the tenant id from the URL or the body instead of from the verify result.
- *Gets:* any valid agent in any tenant writes into any other.
- *Needs:* one agent anywhere.
- *Detection and mitigation:* the middleware sets tenant and agent on the request context and handlers are forbidden to read them from anywhere else. **Required test:** post as tenant A to tenant B's path on every route; every response is a refusal.
- *Residual:* none if enforced by test.

**T10 Recovery twin stolen from a sleeping or offline host**

- *Does:* copies the twin's key, the one key at rest, from a laptop that is asleep, from a backup, a disk image or a volume snapshot.
- *Gets:* exactly one move, `ACTIVATE`. While the owner is silent it succeeds; the thief becomes head, rotates and keeps rotating, and posts as the agent until the owner wakes, up to 72 hours. Indefinitely if the owner's process never returns (the laptop was stolen, the pod was deleted for good): a thief who keeps extending never goes stale and only the soft signals watch.
- *Needs:* read access to one file.
- *Detection and mitigation:* the moment the owner's process sends anything on its old head, H2 fires and the chain halts with both sides in the finding; the human voids the thief's generations back to the fork parent and the owner resumes from its memory key. Before that: S1 (new source after silence; quarantine on the token tier), S7, and S3, S4 and S5 on the thief's behavior. Timeline above.
- *Residual:* the sleeping-laptop window is the price of resuming without a human. Shorten it with a per-tenant setting that requires approval for an `ACTIVATE` from a new network, and with disk encryption on laptops. Close the never-returns case by retiring the chain when the agent is decommissioned, which makes any later use H2.

**T11 Enrollment token stolen from CI/CD or an operator**

- *Does:* mints genesis blocks for any agent id in the token's tenant.
- *Gets:* chains that, once approved, post as agents that do not exist, or collide with real ones (T20).
- *Needs:* one CI/CD secret or an operator's machine. The token is never on an agent.
- *Detection and mitigation:* every token-tier genesis waits in the approval queue; S8 on minting rate; `token_fp` in every block finds every chain the token minted in one query, so the sweep after a leak is one statement.
- *Residual:* the approval queue is the only gate, which makes T13 the real risk. Give tokens a short life and a mint quota.

**T12 Single sign-on session or identity provider compromise**

- *Does:* uses a phished single sign-on session or a stolen refresh token to mint a chain in the human's name.
- *Gets:* a high-tier (single sign-on) identity, auto-approved with no human in the loop, for as long as it goes unnoticed. Existing chains are untouched.
- *Needs:* an identity-provider-level compromise, outside AuthChain's perimeter and already defended by MFA.
- *Detection and mitigation:* one live chain per human by default; a notification to the human on every genesis in their name; S1 and S5 on the new chain.
- *Residual:* the high tier trades the approval gate for user experience; the notification is what keeps it honest.

**T13 Approver compromise or rubber-stamp approval**

- *Does:* holds an approver's seat, or is an approver who bulk-approves without reading.
- *Gets:* every queued genesis (T11, T18, T19) becomes a trusted agent.
- *Needs:* a seat, or a human habit.
- *Detection and mitigation:* approver and time are written into Origin and copied forward, so every block names who let it in. The queue groups by `token_fp`, issuer and source so a burst from one token is one decision, not fifty. Approvals from a new approver account alert.
- *Residual:* the approval UX is out of scope for ADR-001; this threat is why it must not be an afterthought.

**T14 Operator compromise**

- *Does:* halts chains as denial of service; un-halts a chain they forked and chooses "resume as recorded" so their branch stays head; or voids the honest generation after a fork so the owner is locked out and their copy wins.
- *Gets:* one tenant's chains.
- *Needs:* an operator's seat at the customer or at the vendor.
- *Detection and mitigation:* the finding shows both sides (certificates, source addresses, times) so a careless choice is visible; every un-halt is itself a logged, attributable event; two-person un-halt for chains halted by a hard signal is a cheap per-tenant option.
- *Residual:* the human in the loop is a strength against automation and a weakness against insiders.

**T15 Forged verify replies on the API to chainauth hop**

- *Does:* impersonates chainauth to an API from inside the service network, or alters its replies.
- *Gets:* authorizes anything on that API; every tenant on it.
- *Needs:* an internal network position.
- *Detection and mitigation:* mTLS between APIs and chainauth with its own private CA, or verify replies signed by a chainauth key the middleware pins. Never a plain HTTP hop on the assumption that the network is private.
- *Residual:* none if the hop is authenticated.

#### Medium

**T16 Head key read from process memory**

- *Does:* reads the key from a core dump shipped to a crash reporter, from swap, with a debugger, or from `/proc` after a container escape.
- *Gets:* ordinary requests for the rest of the key's 11 minutes. Could also `EXTEND` first; then the owner's `EXTEND` is the fork and the thief's child is the recorded head, which is why the human must void rather than resume in that finding. If the owner's process dies before that rotation and never returns, the thief holds the chain indefinitely with only soft signals watching.
- *Needs:* a memory read, which is why this stays Medium despite the indefinite case.
- *Detection and mitigation:* H1 or H2 at the owner's next rotation, nine minutes at most. Library: disable core dumps, lock the key's pages, zero on rotation. Retiring the chain on decommission closes the never-returns case. Timeline above.
- *Residual:* repeated reads at every rotation equal T05.

**T17 Cloned identity**

- *Does:* an operator bakes a genesis block, or a running agent's directory with its twin, into a VM or container image, or copies it to a second machine to "scale".
- *Gets:* nothing on purpose. Every clone `ACTIVATE`s or `EXTEND`s the same chain and H1 fires continuously; a tenant drowning in self-inflicted forks stops reading findings, and a real fork hides in the noise.
- *Needs:* no attacker; a mistake.
- *Detection and mitigation:* refuse to start when the device fingerprint (a hash of hardware identifiers recorded on the chain at genesis) differs from the recorded one and the twin is already void; an installer that mints at first boot rather than at image build; documentation: one agent, one chain, one host.
- *Residual:* alert fatigue is a real attack surface.

**T18 Workload identity token theft**

- *Does:* steals a Kubernetes service account token mounted into the wrong pod, or reaches a cloud metadata credential through SSRF.
- *Gets:* medium-tier genesis blocks, queued only if the tenant turned the queue on. New chains in that tenant.
- *Needs:* the platform token.
- *Detection and mitigation:* default the medium tier's queue to on for the first chain from a new workload identity; bind the agent id to the workload's own identity so one token cannot mint chains for arbitrary ids.
- *Residual:* the platform's own token hygiene.

**T19 Genesis hand-off interception on the token tier**

- *Does:* reads the genesis block and its key from configuration management before the agent's first `EXTEND`, and `EXTEND`s first.
- *Gets:* the chain. The honest agent's `EXTEND` then forks and the agent never comes up, which an operator notices.
- *Needs:* read access to the install-time secret in its hand-off window.
- *Detection and mitigation:* a short validity on block #0 (minutes, not the standard 11). The agent `EXTEND`s before approval, so the approver sees the source address of whoever actually holds the chain; block #0 retires like any head on that first `EXTEND`, its key zeroed and the handed-over file deleted, so the secret is dead within seconds of the honest agent starting.
- *Residual:* the hand-off is the customer's configuration management.

**T20 Agent-id collision**

- *Does:* mints a genesis for a `(tenant, agent)` that already has a live chain.
- *Gets:* if accepted, the honest agent is evicted or two chains share an identity.
- *Needs:* any genesis right in the tenant.
- *Detection and mitigation:* hard signal H7. The genesis is refused and the live chain is halted at once; the finding shows the live head and the attempt's Origin (bootstrap, `token_fp`, issuer, source), so a forgotten retire is un-halted as recorded and a stolen bootstrap credential (T11, T12, T18) is attributed. Replacing a chain on purpose is an explicit retire-then-genesis operator action.
- *Residual:* anyone with a genesis right in the tenant can halt one agent by name; Origin names them.

**T21 Backup restore revival**

- *Does:* nothing; a point-in-time restore of the ledger reverts state.
- *Gets:* halted chains active again, a retired head is head again (so a head key stolen in that window works again), void twins pending, the nonce set empty.
- *Needs:* a restore event.
- *Detection and mitigation:* halt every chain changed after the restore point and force re-enrollment. Make it part of the restore runbook and automate it from the restore timestamp; synchronous replication so a failover never needs it.
- *Residual:* the procedure not being run, or run late.

**T22 Algorithm downgrade**

- *Does:* with a head key, mints a child on the weakest algorithm identifier the verifier accepts.
- *Gets:* the chain continues on a weaker scheme.
- *Needs:* a head key plus a permissive verifier.
- *Detection and mitigation:* a per-tenant allowed set with a floor; a child's scheme is never weaker than its parent's unless an operator opened a migration window. **Required test:** a child on each disallowed or weaker identifier is refused through `EXTEND` and `ACTIVATE`.
- *Residual:* none if enforced.

**T23 `Chain-Sig` canonicalization gaps**

- *Does:* exploits a middleware that hashes a body a proxy has re-encoded (gzip, chunking), normalizes a path differently from the client, or takes the host from a header the attacker controls.
- *Gets:* a tampered request that verifies.
- *Needs:* an on-path position behind a re-encoding proxy, or a crafted request.
- *Detection and mitigation:* hash the raw bytes as received and specify that proxies must not re-encode; sign the path exactly as sent and compare before any normalization; take the host from the TLS SNI the middleware terminated, not from a header. **Required test:** a published test vector set covering each gap, run against every middleware implementation.
- *Residual:* customer proxies the vendor does not control.

**T24 chainauth unavailable for more than 11 minutes**

- *Does:* floods `EXTEND` or `ACTIVATE`, or simply benefits from an outage.
- *Gets:* certificate validity bounds ordinary requests, so when `EXTEND` cannot be acknowledged for 11 minutes every agent's head expires and every API refuses it. The service is a single point of authentication for every API by decision.
- *Needs:* no secret.
- *Detection and mitigation:* rate limits per chain and per source on `EXTEND` and `ACTIVATE` (both are a few per agent per rotation at most); horizontal replicas over the synchronously replicated ledger; agents buffer metrics through the gap.
- *Residual:* open question: may an API accept an expired head whose chain is otherwise healthy while chainauth declares an outage, trading a wider stolen-key window for availability?

**T25 Per-agent network denial until stale**

- *Does:* blocks one agent's path for 72 hours.
- *Gets:* the chain goes stale; a human must act.
- *Needs:* control of one agent's network for three days.
- *Detection and mitigation:* stale is a notification, not a halt; the agent resumes on its own when the path returns if the human has not yet re-enrolled it.
- *Residual:* availability only.

#### Low

**T26 Replay-induced halt**

- *Does:* a party that terminates TLS between agent and API replays a request it saw.
- *Gets:* H5 fires and the chain halts. A denial, nothing else.
- *Needs:* an on-path TLS-terminating position, which is the stronger T06 or a corporate proxy the customer installed.
- *Detection and mitigation:* H5 can be alert plus drop rather than halt on tenants that run such proxies.

**T27 Ledger read**

- *Does:* obtains a dump, a replica, or a backup.
- *Gets:* public material only, so no impersonation, which is the design's central guarantee. What leaks: the map of tenants and agents, source addresses and active hours, and the human names in Origin. Useful for targeting T10 and T13.
- *Needs:* read access to a backup.
- *Detection and mitigation:* encrypt backups; treat the ledger as confidential even though its contents are not secret.

**T28 PII in Origin**

- *Does:* reads `issued_by` and `approved_by` from a certificate captured by a proxy or a log; the client presents it in every handshake.
- *Gets:* the names of the accountable humans.
- *Detection and mitigation:* store identifiers (employee ids) rather than names, or a hash with the lookup in the ledger.

**T29 Weak client randomness**

- *Does:* nothing; an entropy-starved container or a cloned VM repeats nonces or weakens key generation.
- *Gets:* H5 halts the owner's own chain. ML-DSA signing is robust to bad randomness in a way ECDSA is not, so the key is the lesser concern.
- *Detection and mitigation:* the library mixes a per-process counter into the nonce and refuses to start without a working `crypto/rand`.

**T30 Client clock manipulation**

- *Does:* skews the agent's clock by NTP spoofing.
- *Gets:* requests stamped outside the server's window are refused; minted certificates with a long validity are bounded by the server (T08). No gain beyond denial once the server enforces validity by its own clock.

**T31 Enumeration and 401 noise**

- *Does:* presents unknown certificates or guesses ids.
- *Gets:* 401s. SPIFFE IDs are predictable but worthless without a key.
- *Detection and mitigation:* S6 counts them; rate-limit and move on.

### What the design already closes

- **No shared secret anywhere.** The server holds public material only, so T03 and T27 are integrity and reconnaissance problems, not impersonation.
- **Two bindings per block.** Issuer signature plus Previous Block hash make the ledger self-checking from outside, which is the only defense against T01 and T03.
- **One key in memory, one on disk, both rotated every nine minutes.** T16 is bounded to minutes; T10 is bounded to the staleness window and is loud the moment the owner speaks. Both bounds assume the owner returns; retiring a chain on decommission covers the case where it does not.
- **Per-request signature with nonce and host.** Replay (T26) is an alarm, not an attack, and header injection behind a proxy (T07, T15) still needs the key.
- **Chain record over certificate contents.** T08 and T22 fall to a verifier that compares bytes instead of trusting fields.
- **One live chain per identity.** A genesis against a live id is H7: refused, and the live chain halted with the attempt's Origin in the finding, so T20 is an alarm, not a takeover.
- **Origin copied forward.** Every block names the human who issued and approved it, so T11, T13 and T14 leave attribution behind them.

### Open items raised by this model

- Decide whether an API may accept an expired-but-current head during a declared chainauth outage (T24).
- Add to the chainauth service API design: an external chain-audit read path, an append-only state-change log (T01, T03), and a retire operation for decommissioned agents (T10, T16, T20).
- Add to the agent library: disable core dumps, lock and zero key pages (T16); refuse to start without `crypto/rand` (T29); log server certificate fingerprint changes (T06).
- Add to the verifier: validity and algorithm policy on every minted child (T08, T22); H7 on genesis (T20); raw-bytes canonicalization rules and test vectors (T23).
- Add per-tenant options: approval for `ACTIVATE` from a new network (T10); two-person un-halt after a hard signal (T14); medium tier queue on by default for a new workload identity (T18).
- Revisit the out-of-scope ruling on CA tooling and root rotation once the chainauth service API is designed (T06).

## Rationale

- **Three stated axes instead of a single score.** A composite score such as CVSS or DREAD hides the judgement inside arithmetic. Writing blast radius, silence and cost in every row lets a reviewer contest one axis without rejecting the rank.
- **Silence as an axis.** AuthChain's claim is that copies are detected by the protocol. The axis that measures how long an attack runs before a hard signal fires is the one that tests that claim, threat by threat. A design review that scores only impact and likelihood could not see the difference between T10 (loud when the owner returns) and T05 (never loud).
- **Ranking the code path.** T08, T09, T22 and T23 are sound in the design and catastrophic in a single careless implementation. Ranking them on intent would let them slip out of the test plan; ranking them on the failing path puts a named test against each.
- **Humans as components.** Approvers and operators hold more power over a chain than any key does. T13 and T14 outrank most technical threats for that reason, and they are the argument for approval-queue grouping, two-person un-halt and findings that show both sides.
- **Accepting T05.** Every credential scheme falls to a fully compromised host. What a scheme can do is bound the damage to one identity and keep the identity's authority small. Stating the acceptance keeps the design honest about what zero trust means here.

## Consequences

### Positive

- Every threat identifier a finding or a soft signal cites resolves to a description with a recommended human action.
- The implementation inherits four named tests (T08, T09, T22, T23) and a list of library, verifier and per-tenant requirements before any code exists.
- The chainauth service API design starts with its audit read path, state-change log and retire operation already required.
- Tenants can read which per-tenant options close which threats.

### Negative

- Four Critical rows (T01 to T04) are outside the protocol's reach and depend on operational controls: external audit, release signing, database access policy, algorithm agility.
- The owner-never-returns case for T10 and T16 is closed only by an operator retiring the chain on decommission, which is a process, not a mechanism.
- The high tier (T12) trades the approval gate for user experience and relies on a notification to the named human.
- The approval queue is the only gate behind T11, T18 and T19, so T13 concentrates risk on the approver and on the approval UX.

### Mitigations

- The external chain audit, the append-only state-change log and the retire operation are inputs to the chainauth service API design, not follow-ups.
- Signed, reproducible builds with two humans per release and a signed root rollover are release-process requirements for the agent library.
- Approval-queue grouping by `token_fp`, issuer and source, and an alert on approvals from a new approver account, are requirements on the console design.
- The three per-tenant options (approval for `ACTIVATE` from a new network, two-person un-halt after a hard signal, medium-tier queue on by default for a new workload identity) are designed as switches with their threat identifiers beside them, so a tenant sets them with the trade-off in view.

## Alternatives Considered

### STRIDE categories as the primary structure

**Not adopted.** STRIDE (spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege) is a good checklist for finding threats and was used that way. As the organizing structure it scatters one boundary's threats across six headings; the surface diagram and the register are organized by boundary and by rank so a reader sees what each component is worth to an attacker.

### A composite numeric score (CVSS, DREAD)

**Rejected.** A single number hides which axis drives the rank. Three stated axes and a severity band keep the judgement visible and contestable row by row.

### Ranking on design intent for the "must be implemented" rows

**Rejected.** T08, T09, T22 and T23 would rank Low on intent and the tests that enforce them would compete for priority with everything else Low. Ranking on the failing code path keeps them in the test plan.

### Treating the human roles as out of scope

**Rejected.** Approvers and operators can admit, evict and lock out chains. Leaving them out would have left the two highest-leverage positions in the design unexamined.

## Notes

- The terms table at the top of Implementation gives each ADR-001 term the meaning this document relies on; ADR-001 is the definition of record.
- The diagrams are generated from scripts that share one threat register, so a renumbering or a re-rank is one edit and the surface, matrix and timeline never drift from the table.
- The example identity throughout is the one in ADR-001: `spiffe://kubecost.io/acme-7f3a/prod-east-01`, chain `ch_7Q2k9`.

## References

- [ADR-001: AuthChain, Chained Certificate Identity for Long-Running Agents](001-chained-certificate-identity.md)
- NIST SP 800-207, Zero Trust Architecture: https://csrc.nist.gov/pubs/sp/800/207/final
- NIST SP 800-154 (draft), Guide to Data-Centric System Threat Modeling
- Shostack, Threat Modeling: Designing for Security (STRIDE)
- FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA)
- FIPS 180-4, Secure Hash Standard
- RFC 5280, Internet X.509 PKI Certificate and CRL Profile

## Change Log

| Date | Change |
|---|---|
| 2026-12-14 | Initial draft (v0.1): 31 threats against the design as decided that day, three axes, four severity bands, three diagrams |
| 2026-12-15 | T20 closed by H7 (one live chain per identity); T10 and T16 read "indefinitely if the owner never returns" with retire-on-decommission as the mitigation, severities unchanged; S10 and S11 demotions reflected in the detection columns |
| 2026-12-17 | Reformatted as ADR-002 for this repository; T03 mitigation restated for bounded retention (event log reconciled against the certificate table; partition-drop job as the only deleter); named tests attached to T08, T09, T22 and T23; "chain" replaces "stream" throughout |
| 2026-12-18 | Reader-load pass: terms table added so the register and detail entries read without ADR-001 open (chain structure, generation and fork, SAN, un-halt choices, approval queue, every hard and soft signal); cross-reference hops replaced with the fact in place; matrix orientation stated; "retired" no longer used for a withdrawn threat |
