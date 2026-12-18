# ADR-001: AuthChain — Chained Certificate Identity for Long-Running Agents

**Status:** Proposed
**Date:** 2026-12-17
**Deciders:** AuthChain Maintainers

## Context

Long-running, non-human agents (metrics collectors, exporters, cost agents) authenticate to an API for months at a time. The usual credential is a static bearer token issued at install and copied into configuration. That token is a secret at rest on every host that runs the agent, it is identical on every request, and a copy of it is indistinguishable from the original. When one leaks, the API has no way to tell the thief from the agent until a human notices and rotates it.

Token exchange (short-lived tokens refreshed from a long-lived one) moves the problem rather than solving it: the refresh credential is now the long-lived secret, and a stolen refresh token still produces valid short-lived tokens that look exactly like the owner's.

AuthChain takes a different approach. An agent's identity is a **chain**: an ordered chain of X.509 certificates in which each certificate (a **block**) is signed by the private key of the one before it and carries a hash of it. The agent mints the next block itself, with a fresh key pair that never leaves its process, every nine minutes. The verifier keeps the current head, the pending recovery twin and every block retired within a retention window. Because each block is bound to its parent twice and the verifier holds the recent history, a copied credential cannot be used silently: the moment two parties try to extend the same parent, or a retired block reappears on the wire, the protocol itself proves a copy exists and the chain halts.

Other approaches in the industry to continuously rotating machine credentials share a common shape: a block or token is a random bearer value with no cryptographic link to its neighbors, the server mints and delivers each new value, and the per-request proof is a hash over a sliding window of recent values. The window, the server-delivered secrets and the bearer semantics are all compensations for the absence of asymmetric cryptography, and each carries a failure of its own: the server must retain enough history to recognize an old proof or a stolen copy gets a plain reject instead of an alarm, a lost reply during an advance makes an honest retry look like theft, and every delivery message is a secret on the wire. AuthChain is a new concept with no prior art: the agent mints its own blocks as X.509 certificates with keys that never leave the process, each block is bound to its parent by both a hash and the parent's signature, and the credential binds the head only. Nothing secret ever crosses the wire and the ledger holds the proof of history, so the window and its failure modes do not arise. This document records the design as it stands after its reviews.

The goal behind all of this is zero trust authentication for every agent: no implicit trust from holding a token, every connection verified on its own, the breach of any one component assumed. The [Zero Trust Alignment](#zero-trust-alignment) section maps the design onto IBM's definition of zero trust and shows where each of its three principles is enforced.

Three constraints shaped the result:

- **Not another token-exchange protocol.** Private keys on the client are allowed, but only one is ever live, it is generated in the process, and it is replaced every rotation.
- **Every algorithm is quantum safe.** ML-DSA-65 signatures, SHA-384 hashes, a hybrid ML-KEM key exchange, and ML-DSA client authentication in TLS 1.3. All of it is in the Go 1.27 standard library.
- **Nothing to install besides the agent.** No sidecar, no proxy, no mesh. The agent library and a thin middleware in each API are the whole footprint on the client and API side.

## Requirements

### Goals

- Meet the definition of zero trust authentication: every request from every agent is verified on its own, no connection is trusted for having been trusted before, and the compromise of a server, a database or an agent host is assumed and contained.
- Give each agent a single long-lived identity (a SPIFFE ID) whose credential changes every nine minutes without any secret crossing the wire.
- Make a copied credential detectable by the protocol itself, not only by behavioral heuristics. A fork, a replay or a retired block on the wire halts the chain.
- Survive agent restarts and host sleep without a new identity or a human in the loop, so pod reschedules and laptop lids do not churn the identity.
- Record, in every block, how the chain started and which human issued and approved it, so any block names the accountable person without a lookup.
- Keep only public material on the server. A database compromise or a backup leak must not let anyone act as any agent.
- Use post-quantum algorithms end to end, including the TLS handshake, from the standard library of the implementation language.
- Keep the agent-side footprint to a library linked into the agent and a middleware linked into the API.

### Non-Goals

- **General-purpose authentication.** AuthChain is for long-running agents that are always up and have exactly one replica per identity. Shared credentials across replicas, read-only filesystems, serverless functions and CI jobs are out of scope and documented as such rather than designed around.
- **Human sign-in.** Humans appear only as the issuers and approvers of chains. How a human signs in to an identity provider is the identity provider's business; AuthChain consumes the resulting assertion once, at genesis.
- **Authorization.** The verifier returns who the caller is (tenant, agent, tier, issuer). What they may do is the API's decision.
- **Private CA tooling and root rotation.** The verifier's own TLS certificate comes from a private ML-DSA CA whose root is pinned in the agent library. Building that CA and rotating its root inside shipped agents is a follow-up design.
- **Approval queue and admin console UX.** This document fixes the protocol's inputs to those surfaces (which tiers wait for approval, what the finding on a halt contains); the surfaces themselves are separate design work.
- **Prescribing alert routing.** The intrusion signals and chain statuses are defined here. What notifies whom is tenant configuration.

### User Stories

#### Enroll a metrics agent in a cluster

As a **platform operator**, I want an agent deployed as a Kubernetes workload to mint its own identity from its projected service-account token, so that no static credential is in the manifest, the image or the cluster.

#### Enroll an agent on a developer laptop

As a **developer**, I want to sign in once through my organization's single sign-on and have the agent on my laptop obtain an identity that keeps working across sleep, reboots and weekends, so that I am not re-authenticating every morning.

#### Enroll a fleet with an enrollment token

As a **CI/CD pipeline or operator**, I want to mint genesis blocks for a batch of agents with one enrollment token that never reaches the agents themselves, and have every chain from that token land in an approval queue grouped by the token, so that a leaked token is one query to find and one action to halt.

#### Detect a stolen credential

As a **tenant security owner**, I want a credential copied from a running or sleeping host to halt the chain the first time it collides with the owner's, with a finding that shows both sides, so that I can decide whether to resume or roll back without re-enrolling the agent.

#### Verify a request from an API

As an **API developer**, I want to link a middleware that does an mTLS handshake, asks the verifier one question and hands me the caller's tenant and agent, so that my API stays stateless and never writes to the identity ledger.

## Decision

Build AuthChain as a **chain of X.509 v3 certificates in the SPIFFE SVID shape**, minted by the agent, verified against a ledger that holds the current generation and retains retired blocks for a bounded window.

- Each block is signed by its parent's ML-DSA-65 private key (the parent is its Issuer) and carries SHA-384 of the parent's DER in a critical **Previous Block** extension. Two bindings to the parent.
- The per-request credential binds the **head** block only: a TLS 1.3 mTLS handshake with the head certificate, plus a `Chain-Sig` header signed with the head key over method, path, body hash, host, time and nonce. The ledger's event log, not the credential, is the record of history.
- Every nine minutes the agent mints two children of the head in one `EXTEND` call: the **next head**, whose key lives in memory only, and a **recovery twin**, whose key is the one thing written to disk. The twin's only legal move is `ACTIVATE` after a restart.
- A separate **chainauth** service owns the ledger (Postgres, public material only) and serves genesis, `EXTEND`, `ACTIVATE` and verification. Every API that accepts agents links a **thin middleware** that terminates mTLS and calls the service.
- The protocol itself proves forks, replays and reuse of retired blocks (**hard signals**, halt), and the ledger provides the context for behavioral checks (**soft signals**, alert or quarantine). After a halt the same chain continues once a human un-halts it; there is no re-enrollment.
- Three bootstrap tiers seed the genesis block: single sign-on (high, auto-approved), workload identity (medium, approval optional per tenant) and enrollment token (low, approval mandatory). The tier, issuer and approver are recorded in every block's **Origin** extension.

## First Principles

In priority order; when two conflict, the higher one wins.

1. **The protocol detects copies; heuristics only add context.** Every design choice that can turn a stolen credential into a cryptographic collision (two children of one parent, a retired block on the wire, a repeated nonce) is preferred over one that relies on noticing odd behavior. Soft signals exist, but no security claim rests on them alone.
2. **Exactly one live private key, generated in the process, replaced every rotation.** Anything that would require holding more keys, longer, or anywhere else, is rejected. The recovery twin is the deliberate, bounded exception: one key on disk that can do one thing.
3. **Nothing secret crosses the wire and nothing secret rests on the server.** Certificates are public. The server stores public material. A server or backup compromise reveals who runs what, never how to impersonate them.
4. **Continuity over re-enrollment.** A restart, a sleep, a false-alarm halt or a database restore must not mint a new identity when the old one can safely continue. Identity churn destroys the history that makes detection work.
5. **Accountability travels in the block.** Who started a chain, how, and who approved it is in every certificate, byte for byte, so an engineer with `openssl` and one block can name the human.
6. **Standards where they fit, deviations named.** SPIFFE ID and SVID shape, RFC 5280 fields, FIPS algorithms, TLS 1.3. Where the design departs from a standard (CA:TRUE on a leaf, ledger lookup instead of path validation) the departure is deliberate, recorded, and has a documented conformant alternative.
7. **Algorithm agility is one rotation.** Every block carries its own algorithm identifier and a child may use a different scheme from its parent, so a migration needs no flag day.

## Implementation

### Terms

| Term | Meaning |
|---|---|
| Chain | One agent identity: an ordered chain of blocks from genesis to head, identified by `chain_id` and a SPIFFE ID |
| Block | One X.509 v3 certificate in the chain |
| Head | The block whose key signs requests right now |
| Genesis | Block #0, self-signed, minted by the bootstrap tier |
| Recovery twin | Block #NR, minted with head #N, key on disk, usable only for `ACTIVATE` |
| `EXTEND` | The agent registers the next head and its twin as children of the current head |
| `ACTIVATE` | After a restart, the agent makes its pending twin the head |
| Ledger | The chainauth service's Postgres: each chain's record, its current head and pending twin, every block retired or voided within the retention window, and the event log of every genesis, `EXTEND` and `ACTIVATE` |
| Tier | How the chain was bootstrapped: single sign-on, workload identity or enrollment token |

### Anatomy of a block

Every block is one X.509 v3 certificate. Three kinds exist: the **head** (the ordinary case), the **genesis** block and the **recovery twin**. The diagrams below are generated from one script so the three never drift. Each groups the fields on the left and shows the same certificate as `openssl x509 -text -noout -certopt ext_parse` prints it on the right, color-matched. Green italic lines are what the server checks.

The three AuthChain extensions live under an interim arc, `2.25.482060519`, a random 31-bit component under the 2.25 root. The permanent home is a sub-arc under a registered private enterprise number; the request is a follow-up and the arc is one constant in the library. Children: `.1` Chain, `.2` Previous Block and `.3` Origin.

#### The head

![Head block #1042 of chain ch_7Q2k9](images/cert_anatomy.svg)

Head #1042 of chain `ch_7Q2k9`.

- **Standard fields.** A random 128-bit serial for uniqueness only; the parent as Issuer; eleven minutes of validity (nine of rotation plus two of grace); an ML-DSA-65 public key whose private half lives in memory and dies with the process. The Subject is `O = <tenant id>, CN = <agent id> #<seq>`, with an `R` suffix on the twin; it is for humans and `openssl` output only. The identity the verifier checks is the SAN.
- **Standard extensions.** The SPIFFE ID in the Subject Alternative Name, identical on every block of the chain. `CA:TRUE` and `keyCertSign` so the block can sign the next one. Extended Key Usage carries both client and server authentication, as the SPIFFE specification asks. Each block has its own Subject Key Identifier; the Authority Key Identifier is the parent's.
- **Chain** extension: `chain_id`, `seq` and `role` (head or recovery). The sequence is never the serial.
- **Previous Block** extension: SHA-384 of the parent certificate's DER, critical. The hash link.
- **Origin** extension: `bootstrap` (sso, workload or token), `token_fp`, `issued_by`, `approved_by`, `approved_at`. Written by chainauth at genesis, approval fields filled on the first block minted after approval, then copied forward unchanged and checked byte for byte, so any block names the accountable human without a lookup. A changed SAN or Origin on an `EXTEND` child halts the chain (H6). The token fingerprint, the first sixteen bytes of SHA-384 of the bootstrap credential, lets one query find and halt every chain a leaked token minted.
- **Signature.** The parent's, so this is an ordinary X.509 chain step and the second binding to the parent.
- **Validity bounds ordinary requests only.** `EXTEND` and `ACTIVATE` accept an expired block until the chain is stale, so a laptop that slept resumes its own chain on wake. A head and its twin are minted together and share both dates.
- **Lifecycle.** Minted with its twin in the ninth minute of the previous head and sent in one `EXTEND`; it is the head once the acknowledgement arrives. It is `retired` when the next head is accepted, or when its twin is activated after a restart; the key is zeroed at rotation. A retired head on the wire is H2. Kept in Postgres for the 72-hour staleness window. Block #0 follows the same rule.

#### Genesis

![Genesis block #0](images/cert_genesis.svg)

Block #0, the start of the chain. It differs from a head in four places.

- **Self-signed.** Issuer equals Subject and the Authority Key Identifier is its own Subject Key Identifier. There is no parent key yet; trust comes from Origin and the approval queue, not from this signature.
- **No Previous Block.** The chain starts here. This certificate's hash is block #1's Previous Block. The server requires the extension to be absent on sequence 0 and present everywhere else.
- **Origin without approval.** Bootstrap method, token fingerprint and issuer are set at genesis; `approved_by` and `approved_at` are empty for as long as the chain is `pending`. On the single sign-on tier, which is auto-approved, they are the signed-in identity and the genesis time, so every block names a human with no special case.
- **No recovery twin.** The first twin is #1R, minted with #1 at the agent's first `EXTEND`.

Rules that follow:

- **chainauth is the only author of Origin.** The verifier compares Origin byte for byte, so the client never composes it. The genesis reply returns the canonical Origin string; once the approval queue clears the chain, the next `EXTEND` acknowledgement and the status call return the completed string. The client copies those bytes into every block it mints.
- **Approval never blocks the agent, only its requests.** On every tier the agent's first act is `EXTEND`, before approval; a `pending` chain accepts `EXTEND` and `ACTIVATE` and refuses ordinary requests. The approval fields land on the first block minted after approval. So the approver sees the host that actually holds the chain, and block #0's key is dead within seconds of startup whatever the queue does. Chain status after genesis: `active` on single sign-on and on workload identity with the queue off; `pending` on the token tier and on workload identity with the queue on.
- **One live chain per identity.** A genesis for a `(tenant, agent)` that already has a live chain is hard signal H7: the genesis is refused and the live chain is halted at once. The finding shows the live head and the attempt's Origin (bootstrap, token fingerprint, issuer, source), so an operator who forgot to retire the old chain un-halts it as recorded, and a stolen bootstrap credential is attributed. Replacing a chain on purpose is retire, then genesis.
- **Block #0 is otherwise an ordinary head.** It is `retired` when #1 is accepted and its key is zeroed like any head key. The token tier adds one step: the agent deletes the handed-over file, so that key is useful for exactly one call.

**Who mints it depends on the tier.**

- **Single sign-on.** The user's own process, after signing in through the system browser. The key never leaves the laptop. The chain is auto-approved. The genesis call takes an opaque identity-provider assertion plus a provider id; OIDC (authorization code with PKCE on a loopback redirect) is the first provider shipped, and SAML is a provider plugin in chainauth, not a protocol change.
- **Workload identity.** The agent itself, presenting its platform token (for Kubernetes, the projected service-account token). The key never leaves the pod. The approval queue is optional per tenant.
- **Enrollment token.** CI/CD or an operator mints #0 and hands the block and its key to the agent once, as install-time configuration. The token itself never reaches an agent. The approval queue is mandatory.

#### The recovery twin

![Recovery twin #1042R](images/cert_recovery.svg)

Twin #1042R, minted in the same rotation as head #1042. It is the same certificate in every way that binds it to the chain, and different in every way that matters for storage.

- **Same:** parent, Issuer, Authority Key Identifier, Previous Block hash, SPIFFE ID, Origin, sequence number, Not Before and Not After. The parent signs both children and the client sends both in one `EXTEND`. An expired twin still activates, because validity bounds ordinary requests only.
- **Different:** its own key pair and Subject Key Identifier, its own random serial, and `role=recovery` in the Chain extension. Its private key is the one key written to disk, at mode 0600, and is read only after a restart.
- **Lifecycle.** `pending` while #1042 is the head; presented on anything but `ACTIVATE` it earns a 401 and an intrusion finding (S11), since someone has the disk file. On `ACTIVATE` after a restart it becomes the head, #1042 is retired, a resume event is logged and the client rotates at once. Once #1043 is accepted it is `void`, and a void twin on the wire is a fork. Kept in Postgres for the 72-hour staleness window.
- **Crash safety.** The client writes the new twin to disk before sending `EXTEND` and keeps the previous one until the acknowledgement, so a crash mid-`EXTEND` still leaves one twin the server knows.

#### The three kinds side by side

Genesis in full; the head and the twin as deltas. "Same" means byte for byte the value named. Italic is what the server checks.

| Field | Genesis #0 | Head #1042 (relative to genesis) | Recovery twin #1042R (relative to the head) |
| --- | --- | --- | --- |
| **Standard fields (RFC 5280)** | | | |
| Version | `3` | Same | Same |
| Serial Number | 128-bit random, uniqueness only | Fresh random | Fresh random |
| Signature Algorithm | ML-DSA-65 (FIPS 204, OID `2.16.840.1.101.3.4.3.18`) | Same | Same |
| Issuer | `O = acme-7f3a, CN = prod-east-01 #0` (its own Subject: self-signed) | `O = acme-7f3a, CN = prod-east-01 #1041` (the parent's Subject) | Same as the head |
| Subject | `O = acme-7f3a, CN = prod-east-01 #0`. O is the tenant id, CN is the agent id, `#` and the sequence, with `R` on the twin. For humans and `openssl` output; the verifier checks the SAN. | `O = acme-7f3a, CN = prod-east-01 #1042` | `O = acme-7f3a, CN = prod-east-01 #1042R` |
| Validity | Not Before = mint time; Not After = + 11 min (9 min rotation + 2 min grace). Bounds ordinary requests only; `EXTEND` and `ACTIVATE` accept an expired block until the chain is stale (72 h). | From its own mint time | Same as the head: both are minted together. An expired twin still activates. |
| Subject Public Key | ML-DSA-65, 1952 bytes | Fresh key pair | Fresh key pair |
| Private key (not a certificate field) | Signs block #1, then is zeroed like any head key. On the token tier the agent also deletes the handed-over file. | Memory only; dies with the process | On disk at 0600; read only after a restart |
| Server checks | *Issuer == stored head's Subject (its own Subject on genesis); Not Before within clock skew; algorithm allowed.* | | |
| **Standard extensions** | | | |
| Subject Alternative Name (critical) | `URI:spiffe://kubecost.io/acme-7f3a/prod-east-01` | Same | Same |
| Basic Constraints (critical) | `CA:TRUE`, so the block may sign the next one. Deliberate deviation from X509-SVID §4.1. | Same | Same |
| Key Usage (critical) | Digital Signature, Certificate Sign | Same | Same |
| Extended Key Usage | TLS Web Client Authentication, TLS Web Server Authentication (both, per X509-SVID §4.4) | Same | Same |
| Subject Key Identifier | SHA-1 of its own public key | Its own | Its own |
| Authority Key Identifier | Equal to its own Subject Key Identifier | The parent's Subject Key Identifier. For block #1 that is genesis's. | Same as the head |
| Server checks | *SAN == the chain's SPIFFE ID; CA:TRUE; keyCertSign present; AKI == the stored head's SKI (its own on genesis).* | | |
| **AuthChain extensions (arc `2.25.482060519`, interim)** | | | |
| Chain (`.1`) | `chain_id=ch_7Q2k9;seq=0;role=head`. Sequence 0 has no twin; the first twin is #1R. *seq == 0 and the chain has no blocks; chain_id is fresh; no live chain for this SPIFFE ID, else H7.* | `chain_id=ch_7Q2k9;seq=1042;role=head` *seq == head_seq + 1; exactly one head and one recovery per seq; chain_id matches the TLS certificate's chain.* | `chain_id=ch_7Q2k9;seq=1042;role=recovery` *At `EXTEND`, seq == head_seq + 1 and exactly one recovery per seq. At `ACTIVATE`, state == pending and seq == the current head's seq.* |
| Previous Block (`.2`, critical) | **Absent.** There is no parent; this certificate's hash is block #1's Previous Block. *Must be absent on seq 0, present on every other block.* | SHA-384 of parent certificate #1041, DER, 48 bytes. *Equals SHA-384 of the stored head.* | Same as the head: both children hash the same parent. *Equals SHA-384 of the parent, which must be the head at `EXTEND` time.* |
| Origin (`.3`) | `bootstrap=token;token_fp=3f9c...b7a1;issued_by=alex@example.com;approved_by=;approved_at=;` Written by chainauth; the client copies the bytes it returns. Approval fields empty while the chain is pending; on single sign-on they are the signed-in identity and the genesis time. *bootstrap matches how the genesis arrived; token_fp matches a live token of this tenant.* | `...;approved_by=hunter@example.com;approved_at=2026-12-10T19:02:00Z;` The first block minted after approval carries the approval fields, taken from the `EXTEND` acknowledgement; every block after copies Origin forward unchanged. *Equals the chain record byte for byte; a changed SAN or Origin halts the chain (H6).* | Same as the head. *Equals the chain record byte for byte.* |
| **Signature** | | | |
| Signed by | ML-DSA-65, 3309 bytes, with its own private key (sk_0). Self-signed: trust comes from Origin and the approval queue, not from this signature. *Verifies with the certificate's own public key; the chain is then created `active` (single sign-on; workload identity with the queue off) or `pending` (token tier; workload identity with the queue on).* | ML-DSA-65, 3309 bytes, with the parent's private key (sk_1041): an ordinary X.509 chain step and the second binding to the parent. Block #1 is signed by sk_0. *Verifies with the stored head's public key.* | Same as the head: the parent signs both children in the same rotation and the client sends both in one `EXTEND`. *Verifies with the stored head's public key at `EXTEND` time.* |
| **Lifecycle** | | | |
| Who mints it | Per tier: single sign-on, the user's own process; workload identity, the agent presenting its platform token; enrollment token, CI/CD or an operator, who hands the block and its key to the agent once. | The client, every nine minutes | The client, with the head |
| States | Head until #1 is accepted, then `retired` and its key zeroed; the token tier also deletes the handed-over file. The agent `EXTEND`s before approval on every tier; a `pending` chain accepts `EXTEND` and `ACTIVATE` and refuses ordinary requests. | `head` once the `EXTEND` acknowledgement arrives. `retired` when #1043 is accepted, or when #1042R is activated. Kept for the 72 h staleness window. | `pending` while #1042 is the head. `ACTIVATE` after a restart makes it the head and retires #1042. `void` once #1043 is accepted. Kept for the 72 h staleness window. |
| Seen on the wire outside its role | Once retired: a retired or void certificate on any call is H2, halt. | Once retired: H2, halt. Requests signed by it after its twin's `ACTIVATE`: H3, halt. | Pending, on anything but `ACTIVATE`: 401 and a finding (S11). Void: a fork, H2. |

### Extension encoding

Chain and Origin are UTF-8 `key=value;` lists in a fixed key order with no whitespace. Inside a value only `=`, `;`, `%` and bytes outside printable ASCII are percent-encoded, so emails and timestamps read literally in `openssl` output and the lists compare byte for byte. `approved_at` is RFC 3339 UTC with seconds. `approved_by` and `approved_at` are empty, not absent, before approval. Previous Block is a raw 48-byte OCTET STRING.

Key order: Chain is `chain_id`, `seq`, `role`. Origin is `bootstrap`, `token_fp`, `issued_by`, `approved_by`, `approved_at`.

### SPIFFE conformance

Checked against the two SPIFFE standards, both marked *Stability: Stable*: [SPIFFE-ID.md](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md) (the identity) and [X509-SVID.md](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) (the certificate). Section numbers are those documents' headings. The SPIFFE ID conforms in full. The certificate conforms as a leaf except where the `CA:TRUE` decision forces a deviation, which is deliberate and explained below.

| Requirement | Citation | Ours | Status |
| --- | --- | --- | --- |
| Scheme MUST be `spiffe`; no query or fragment | SPIFFE-ID §2 | `spiffe://kubecost.io/acme-7f3a/prod-east-01` | Conforms |
| Trust domain lowercase, `[a-z0-9.-_]`, no userinfo, no port, no percent-encoding | SPIFFE-ID §2.1 | `kubecost.io` | Conforms |
| Path: no empty segments, no `.` or `..`, no trailing slash; segments `[a-zA-Z0-9.-_]` | SPIFFE-ID §2.2 | `/acme-7f3a/prod-east-01`; tenant and agent ids generated from that alphabet | Conforms; enforced at genesis |
| IDs up to 2048 bytes MUST be supported; trust domain at most 255 | SPIFFE-ID §2.3 | 48 bytes | Conforms |
| Scheme and trust domain case-insensitive, path case-sensitive | SPIFFE-ID §2.4 | Verifier compares the path byte for byte, the rest lowercased | Conforms |
| Exactly one URI SAN; more MUST be rejected | X509-SVID §2 | One URI SAN, no other SANs | Conforms |
| Leaf SPIFFE ID MUST have a non-root path | X509-SVID §3.1, §5.2 | Two path segments | Conforms |
| Subject optional; URI SAN MUST be critical if Subject omitted | X509-SVID §3.1 | Subject present and SAN critical anyway | Conforms |
| Key Usage MUST be present and critical on all SVIDs; leaf MUST set `digitalSignature` | X509-SVID §4.3 | Present, critical, `digitalSignature` set | Conforms |
| Leaf EKU SHOULD be present; when present `clientAuth` and `serverAuth` MUST both be set | X509-SVID §4.4 | Both set; the block is never a TLS server, so `serverAuth` is harmless | Conforms |
| Serial, Validity, Issuer: no rule beyond RFC 5280 | X509-SVID §5.1 | Random serial, 11 min validity, parent as Issuer | Conforms |
| Leaf MUST set `cA = false`; validator MUST reject otherwise | X509-SVID §4.1, §5.2 | `CA:TRUE` | **Deviates by design** |
| Leaf MUST NOT set `keyCertSign` or `cRLSign` | X509-SVID §4.3, §5.2 | `keyCertSign` set, `cRLSign` not set | **Deviates by design** |
| Signing certificates MUST NOT be used for authentication; their SPIFFE ID MUST NOT have a path | X509-SVID §3.2 | Every block authenticates and signs its child | **Deviates by design** |
| Trust validation MUST follow RFC 5280 path validation against a CA bundle | X509-SVID §5.1, §6 | No bundle. The server verifies the parent's signature and the hash link, then looks the certificate up by hash in the ledger | **Deviates by design** |

**Why the deviation.** SPIFFE separates a signing certificate (CA, long-lived, never authenticates) from a leaf (authenticates, cannot sign). AuthChain collapses the two: each block is signed by the one before it and authenticates until the next one exists, so every block is both. `CA:TRUE` with `keyCertSign` is what makes the parent's signature an ordinary X.509 chain step that any library can verify, and that signature is the second binding to the parent. The cost is that a stock SPIFFE validator, such as go-spiffe's `x509svid.Verify`, rejects the block under §5.2. That code path is never used: trust comes from the ledger lookup, not from path validation against a bundle, and the agent library's documentation says so.

### Client and certificate chain

![Client and certificate chain](images/client_chain.svg)

The focus view of the client.

- **Each block is a certificate.** X.509 in the SPIFFE SVID shape with an ML-DSA-65 key, bound to its parent twice: the parent's private key signs it (the parent is its Issuer) and the Previous Block extension carries SHA-384 of the parent certificate.
- **One identity for the whole chain.** The SPIFFE ID is `spiffe://<trust-domain>/<tenant-id>/<agent-id>` and is the same on every certificate. The path is tenant then agent, nothing else.
- **Every request.** A TLS 1.3 mTLS handshake with the head certificate, plus a `Chain-Sig` header signed with ML-DSA-65 over method, path, body hash, host, time and nonce.
- **Every nine minutes.** The client generates two key pairs and mints two children of the current head: the next head, whose key stays in memory only, and a recovery twin, whose key is the one thing written to disk. Both go to the chainauth service in one `EXTEND` call with the head hash and a proof signed by the head key. The service stores the next head as `head` and the twin as `pending`.
- **Between sending `EXTEND` and the acknowledgement** the client holds new requests (normally well under a second) and retries the same payload on no reply; it switches on the acknowledgement. The acknowledgement retires the old head, so this is what keeps a request signed under it from landing after retirement. The same child twice is a retry; a different child is a fork. Requests already on the wire when `EXTEND` is sent are not recalled; `EXTEND` runs on the client's own timer at a quiet moment.
- **After a restart** the head key is gone with the process. The client loads the twin from disk, sends `ACTIVATE`, becomes the head under the twin, and rotates at once. The chain and its history continue; no new genesis.
- **A copied twin cannot be used silently.** A pending twin is refused for anything but `ACTIVATE` (a 401 and a finding, S11), so its only move is logged as a resume and collides with the live head, which is a fork.

### Credential check

![Credential check, detailed](images/auth_check.svg)

The end-to-end picture for an engineer, left to right.

- **What the client keeps.** On disk: the public head and recovery certificates, the recovery key at 0600, retired certificates and chain metadata. In memory only: the head key.
- **The chain.** Certificate blocks from genesis to head; the credential binds the head only.
- **The request.** An ordinary API call over mTLS with the head certificate and the signed `Chain-Sig` header.
- **The check.** The API's middleware takes the certificate from the handshake and the header and asks the chainauth service to verify. The service hashes the certificate, looks the hash up, gates on chain status (`halted` refuses every call, `held` still serves requests, `stale` only notifies), verifies the signature, time and nonce, and decides on the certificate's state.
- **Three outcomes.** Head allows. A retired or void certificate, or a repeated nonce, is a suspected fork: halt and alert. A pending twin outside `ACTIVATE` (with a finding, S11), an unknown certificate, a bad signature or a time outside the clock window is a 401.
- **What the API gets back.** The chain's tenant, agent, tier and issuer for its request context. Handlers take the tenant from here and from nowhere else.

![Credential check, simplified](images/auth_check_simple.svg)

The same flow in plain words.

- **What the client stores.** Its identity, the newest certificate with its key in memory, and a spare certificate for restarts with its key on disk. Nothing else to install: no agent, no proxy.
- **The chain.** Each block is a certificate signed by the one before it, replaced every nine minutes together with the spare.
- **The request.** Presents the newest certificate and signs each call, so a copy cannot be replayed.
- **Three outcomes** from the chainauth service: allow, fork suspected (a retired certificate or a replayed request: halt and alert), or reject.
- **Nothing secret crosses the wire** and the service holds public information only.

### Where the ledger lives

- **One chainauth service** owns Postgres and serves genesis, `EXTEND`, `ACTIVATE`, status, un-halt and verification. Intrusion detection, approvals and halts have one home.
- **Thin middleware in every API** that accepts agents: it does the mTLS handshake and calls the service. APIs stay stateless and never write to the ledger.
- **L4 passthrough in front of every API and in front of chainauth.** Cloud load balancers cannot terminate ML-DSA client authentication, so the Go listener terminates TLS itself and the load balancer forwards TCP (PROXY protocol for the source address) and never sees the handshake.
- **Postgres holds public material only**: certificates and hashes, two per rotation, with retired and void ones kept for the retention window (see [Retention](#retention)). No private keys anywhere on the server.
- **Disaster recovery.** Synchronous replication of head and retired-certificate writes, so a failover loses nothing. After a point-in-time restore, chains changed after the restore point are halted and re-enroll. Clients are never allowed to fast-forward the server from their own chain, because that would weaken fork detection.
- **The identity spectrum** seeds the genesis block. Single sign-on is auto-approved. Workload identity goes through the approval queue if the tenant enables it. Genesis blocks minted with an enrollment token always do. The token lives in CI/CD or with an operator, never on an agent; the agent receives only its genesis block.

### Algorithms

Every algorithm is quantum safe.

| Use | Algorithm | Standard | Why this one |
|---|---|---|---|
| Certificate issuer signature (parent signs child) | ML-DSA-65 | FIPS 204 | NIST level 3. Public key 1952 B, signature 3309 B. Native in Go 1.27 `crypto/mldsa` and `crypto/x509`, so certificate minting and verification need no third-party code. |
| Per-request header signature (`Chain-Sig`) | ML-DSA-65 | FIPS 204 | Same key as the certificate, so one key per block. Signing and verification run in well under a millisecond; a 3.3 KB header is nothing at a ten-minute cadence. |
| `EXTEND` proof of possession | ML-DSA-65 | FIPS 204 | Same key again. |
| `prev_hash`, `cert_hash`, body hash, `token_fp` | SHA-384 | FIPS 180-4 | 192-bit preimage resistance against Grover, matching the level-3 signature. CNSA 2.0 requires it and it costs nothing here. |
| TLS key exchange | X25519MLKEM768 (hybrid) | FIPS 203 + RFC 7748 | Go 1.24 and later use it by default. The hybrid is the current IETF and browser consensus. |
| TLS client authentication | MLDSA65 signature scheme in TLS 1.3 | FIPS 204, draft-ietf-tls-mldsa | Go 1.27 `crypto/tls` offers `MLDSA65` as a `SignatureScheme`, so the head certificate authenticates the handshake with the same post-quantum key. TLS 1.3 only. |
| Verifier's own TLS certificate | ML-DSA-65 chain from a private CA, root pinned in the agent library | FIPS 204 | Public CAs do not issue ML-DSA server certificates. CA tooling and root rotation are a follow-up design. |
| Randomness | `crypto/rand` | | Key generation, nonces and the ML-DSA randomized signing mode. |

All of it is in the Go 1.27 standard library (`crypto/mldsa`, `crypto/mlkem`, `crypto/x509`, `crypto/tls`), so no third-party cryptography.

**Sizes.** An ML-DSA-65 certificate is roughly 5.5 KB against about 500 B for Ed25519. The `EXTEND` payload, which carries two certificates, is about 14.5 KB. The per-request header is about 4.5 KB (3.3 KB signature, base64url), within default header limits for Go, Envoy and nginx. Postgres stores two certificates per rotation.

| | ML-DSA-65 | Ed25519 (for comparison) |
|---|---|---|
| Public key | 1952 B | 32 B |
| Private key | 4032 B (or a 32 B seed) | 32 B |
| Signature | 3309 B | 64 B |
| Sign / verify | about 0.3 / 0.1 ms | about 0.05 / 0.1 ms |

**Terminating ML-DSA client authentication.** MLDSA65 client authentication works Go to Go on Go 1.27, fails against OpenSSL in both directions, and no cloud load balancer terminates it. The design keeps it and requires L4 passthrough: the Go listener terminates TLS itself, in front of every API that accepts agents and in front of chainauth. The testbed adds an interop test (Go client to Go verifier) and a negative test through a layer 7 terminator, so the constraint is enforced by CI and not by memory.

### Timing

| Parameter | Default | Meaning |
| --- | --- | --- |
| Rotation | 9 minutes | How often the client extends the chain. Agents post every 10 minutes, so every post rides on a fresh certificate. |
| Grace | 2 minutes | Added to rotation for certificate validity (11 minutes). Bounds ordinary requests only. |
| Staleness | 72 hours | No `EXTEND` for this long marks the chain stale. Covers a laptop shut down over a weekend. Also the default retention window for retired and void certificates (see [Retention](#retention)). `EXTEND` and `ACTIVATE` are accepted until then even on an expired certificate. |

All three are configurable per tenant. The security argument for the long staleness window is context, not expiry: a credential taken from a sleeping laptop produces requests with no matching `EXTEND` from the owner and an `ACTIVATE` from a new place, both of which the intrusion checks below catch.

### Chain and certificate states

| Chain status | Ordinary requests | `EXTEND` / `ACTIVATE` | Set by |
|---|---|---|---|
| `active` | Served | Accepted | Genesis (auto-approved tiers), approval, un-halt, the first `EXTEND` after stale |
| `pending` | Refused | Accepted | Genesis on the token tier, or on workload identity with the queue on |
| `held` | Served | Require approval | A soft signal the tenant has configured to quarantine |
| `halted` | Refused | Refused | Any hard signal, or an operator |
| `stale` | Served | Accepted; returns the chain to `active` | No `EXTEND` for the staleness window (S9) |

Certificate states are `head`, `pending` (a twin awaiting `ACTIVATE`), `retired` (a former head) and `void` (a twin whose generation has passed). A retired or void certificate on the wire is always H2 while it is within the retention window.

### Retention

The verifier does not keep every block forever. What each hard signal needs is small, and only one signal needs anything older than the current generation.

| Signal | Needs | Size |
|---|---|---|
| H1 fork, H3 old head after `ACTIVATE`, H6 rewritten block, H7 duplicate genesis | The chain record, the current head and the pending twin | Constant per chain |
| H5 nonce replay | Nonces seen within one generation | Eleven minutes |
| H2 retired or void block on the wire | The retired and void set | The retention window |

H2 is the only reason to retain anything past the current generation, and the retention window is the only thing that decides how it degrades. A block older than the window is cryptographically dead regardless: expired for ordinary requests, not the head for `EXTEND`, not the pending twin for `ACTIVATE`. Presenting it earns a 401 and a finding instead of a halt, and S6 flags a cluster of them. A thief who sits on a copy for longer than the window was already outside every bound the threat model relies on, since the copies that matter are detected at the owner's next rotation or next request.

Three tiers of storage, each with its own retention:

- **Certificates.** Full DER for the head, the pending twin, and every block retired or voided within the retention window. Default 72 hours, the same value as the staleness timeout, configurable upward per tenant for a longer alarm window. Partitioned by day and dropped by partition.
- **Event log.** One row per genesis, `EXTEND` and `ACTIVATE`: chain, sequence, timestamp, source address, ASN, country, and the hashes of the blocks accepted. This is the record of history the head-only credential leans on: every link was verified when it was accepted, and the log says so. It is per rotation, not per certificate, and falls under ordinary audit retention.
- **Per-chain aggregates** for the soft signals that want months of context (S1, S5): the set of ASNs and countries seen, an hour-of-day histogram, `ACTIVATE` counts. Bounded size, updated on each event, never raw.

Two certificates per nine-minute rotation is 320 per chain per day, about 5.5 KB each.

| Retained | Per chain | 10,000 chains | 100,000 chains |
|---|---|---|---|
| Full certificates, 72 h window | 5.3 MB | 53 GB | 530 GB |
| Full certificates, unbounded | 640 MB/year | 6.4 TB/year | 64 TB/year |
| Hash index only, about 80 B per block, unbounded | 9 MB/year | 94 GB/year | 940 GB/year |

Unbounded retention is not viable at fleet scale even as hashes. The windowed working set is ordinary Postgres territory. Nothing in the protocol or the hard-signal table depends on anything older than the window.

### Intrusion detection

The checks the chainauth service runs. Every signal uses data already in the ledger: each block registration is a server event with a timestamp and a source address, and every request carries a certificate the server already has on file. **Halt** sets the chain to `halted` and refuses every call on it until a human un-halts it; **Alert** logs a finding and notifies, optionally quarantining the chain (`held`). Which soft signals quarantine is a per-tenant setting. Signal numbers are the ones the threat model cites; there is no H4, because the former H4 became S11.

**After a halt, the same chain continues.** A human reviews the finding, which shows both sides of the collision (certificates, source addresses, times), and un-halts in one of two ways:

- *Resume as recorded*: the head stays whatever the ledger holds. Right when the halt was a false alarm (a crash loop, a duplicated `ACTIVATE` from the owner's own host).
- *Void the disputed generation*: every child of the parent at which the fork happened is voided, so the head rolls back to that parent. The owner's process still holds the parent key in memory if it never got an acknowledgement, and in any case holds the previous recovery twin on disk, so it re-extends or activates on its next tick. The thief's child is gone.

No new genesis. The copy that caused the halt may still exist; that is acceptable because every hard signal keeps watching and a second use halts the chain again with both findings attached. Un-halt is cheap to try and cheap to be wrong about.

**Hard signals: the protocol itself proves a copy exists.**

| # | Signal | Meaning | Response |
| --- | --- | --- | --- |
| H1 | `EXTEND` names a parent that already has a different head child | Two parties hold the parent key: a fork | Halt |
| H2 | A retired or void certificate on any call | An old copy of the credential is in use. The client holds new requests between sending `EXTEND` and the acknowledgement, so an honest agent never trips this | Halt |
| H3 | Requests signed by the old head after `ACTIVATE` made the twin the head | The "dead" process is alive, so someone else activated the twin | Halt |
| H5 | A nonce repeats within one generation | Replay of a captured request | Halt |
| H6 | An `EXTEND` child's SAN or Origin differs from the chain record | A forged or rewritten block | Halt |
| H7 | A genesis for a `(tenant, agent)` that already has a live chain | Someone with a genesis right is minting a second identity for a running agent: an operator who forgot to retire, or a stolen bootstrap credential taking the identity over | Refuse the genesis and halt the live chain. The finding shows the live head and the attempt's Origin. Un-halt as recorded if it was a mistake; replacing on purpose is retire, then genesis |

**Soft signals: context, where the protocol alone cannot decide.**

| # | Signal | Meaning | Response |
| --- | --- | --- | --- |
| S1 | `ACTIVATE` after hours of silence from an address, ASN or country the chain never used | A laptop woke somewhere new, or a thief activated a twin copied while it slept | Alert; quarantine on the token tier |
| S2 | More than N `ACTIVATE`s per chain per day (default 3) | Crash loop, or repeated theft attempts | Alert |
| S3 | Requests faster than the agent's 10-minute cadence, or in bursts | Credential in use by something other than the agent | Alert |
| S4 | Payload size or shape outside the chain's own distribution | Abnormal payloads | Alert |
| S5 | Requests at hours the chain has never been active | Use while the owner is away | Alert |
| S6 | Many 401s against one chain or tenant | Credential stuffing or a broken client | Rate-limit, alert |
| S7 | Two `ACTIVATE`s for one generation from different hosts | Both the owner and a thief restarted | Halt once the second arrives |
| S8 | An enrollment token mints chains at an unusual rate | The CI/CD or operator token leaked | Alert; every token-tier genesis is already in the approval queue, and `token_fp` in Origin finds every chain it minted in one query |
| S9 | No `EXTEND` for longer than 72 hours | The agent is gone, or the laptop is away for more than a weekend | Stale: humans re-authenticate, agents notify, nothing blocked until a human decides |
| S10 | `ACTIVATE` arrives, but the server accepted a request signed by the current head less than one grace window (2 min) ago | Either the owner's process restarted right after posting (a rescheduled pod does this routinely), or someone else holds a copy of the twin. The protocol cannot tell which; H3 halts the moment the old process speaks again | Alert, with the last request's source attached |
| S11 | A pending recovery twin on anything but `ACTIVATE` | Someone has the disk file and is probing. A copied twin can only ever `ACTIVATE`, so this proves a copy exists but not that the live head is contested; its `ACTIVATE`, when it comes, is S1 and then H3 or H2 | 401 and a finding with the source attached; S6 rate-limits repeats |

**What a thief gets from each artifact.**

| Stolen | Silent use | Detected when |
|---|---|---|
| Head key from memory | Ordinary requests for at most 11 minutes (certificate validity); `EXTEND` is possible but collides with the owner's next `EXTEND` | H1 at the owner's next rotation, or H2 if the owner rotated first |
| Recovery twin key from disk | None: its only use is `ACTIVATE`, which is logged (S1); any other call is a 401 and a finding (S11) | H3 or H2 at the owner's next request, S10 at once if the owner posted inside the last two minutes |
| Twin key from a sleeping laptop | `ACTIVATE` succeeds (the owner is silent); ordinary requests until the owner wakes | S1 at once if the source is new; H2 when the owner's process wakes and uses its head |
| Genesis token (CI/CD or operator) | Mints new chains for ids that have none | Every one lands in the approval queue (token tier); S8 on volume; a genesis for an id with a live chain is H7 |
| The whole host, memory and disk | Indistinguishable from the agent until behavior diverges | S3, S4, S5; and an operator who retires the chain on decommission |

**Notes for implementers.**

- The hard checks belong in the verifier's request path and in the genesis, `EXTEND` and `ACTIVATE` handlers; they are cheap, since the data is already in the row the lookup returned.
- Soft checks run as a job over the ledger, except S11, which the verifier raises inline when it refuses the twin. A first version is a handful of SQL queries on `chains` and `chain_certs` plus a request log keyed by `(chain_id, seq)`. S10 needs one more column: the time of the last request accepted under each head certificate.
- Record the source address, ASN and country on every block registration and on a sample of requests; S1 and S5 need the history.
- Certificate validity bounds ordinary requests. `EXTEND` and `ACTIVATE` accept an expired head or twin until the chain is stale. The TLS layer accepts the client certificate and the application does the time check.

### Device facts

Device facts (hostname, OS, agent version, source address, and a device fingerprint) travel in the genesis and `EXTEND` requests, not in the certificate. They are shown, searched and used by trust rules, never trusted for identity. The fingerprint is SHA-384 over hardware-bound firmware identifiers (platform UUID and serial on macOS, SMBIOS UUID and BIOS serial on Windows, DMI `product_uuid` and `product_serial` on Linux, the instance id on a VM). Only the hash is stored, on the chain record, never in a certificate. On Kubernetes the fingerprint is SHA-384 over the cluster id (the `kube-system` namespace UID), the namespace, the service account UID and, when the agent has one, the UID of the PersistentVolumeClaim that holds the recovery twin; a DaemonSet uses the node's hardware identifier in place of the PVC term. The pod UID is never used, because it changes on every reschedule. Namespace and service account UID are claims in the projected token chainauth verifies at genesis, so the server recomputes them rather than trusting the report.

## Rationale

- **Certificates instead of bearer blocks.** A random bearer block is a secret that must cross the wire at every rotation and is indistinguishable from its copy. A certificate is public; the secret is a private key that never leaves the process. This one choice is what makes a credential window, server-delivered blocks and drift tolerance unnecessary.
- **Two bindings to the parent.** The hash link makes the chain a ledger: any block's position is fixed by content. The issuer signature makes each step an ordinary X.509 chain step any library can verify and proves possession of the parent key at the moment of minting. Either alone would be defensible; both together let the server verify a child with one stored row and no CA bundle.
- **Head-only credential.** The chain of issuer signatures, each verified at accept time and recorded in the event log, already proves the holder was present at every rotation. Re-proving it per request would mean holding several live private keys, which multiplies the theft surface for no gain.
- **Client mints the child; switch on acknowledgement.** The alternative, server-issued blocks, turns a lost reply into a suspected theft. With the client minting and switching only on the acknowledgement, the same child arriving twice is a retry and a different child is a fork; there is no ambiguous case.
- **Recovery twin on disk.** Agents restart constantly (pod reschedules, laptop reboots). Without a key on disk every restart would be a new genesis, which destroys history and floods the approval queue. The twin is a bounded exception: one key, one legal move, and that move is logged and collides with any live head.
- **Nine-minute rotation, eleven-minute validity, 72-hour staleness.** Agents post every ten minutes, so each post rides on a certificate minted since the last. Two minutes of grace absorbs clock skew and slow networks. Seventy-two hours covers a laptop closed on Friday. Validity bounds ordinary requests only, so a sleeping laptop can still `EXTEND` or `ACTIVATE` on wake.
- **A separate chainauth service.** One place for the ledger, intrusion detection, approvals and halts. A library in every API talking to Postgres directly would make every API a ledger writer and duplicate the detection logic per deployment.
- **Quantum-safe throughout, from the standard library.** The cost is size: certificates ten times larger, headers of a few kilobytes, L4 passthrough because no load balancer terminates ML-DSA client authentication. At a ten-minute cadence the size is irrelevant and the passthrough is a deployment rule the testbed enforces.
- **Un-halt continues the chain.** A halt is a detection, not a verdict. Forcing re-enrollment would discard the chain's identity and history without adding safety, since the hard signals keep watching either way.

## Consequences

### Positive

- A stolen credential cannot be used silently: a copied head key collides within one rotation, a copied twin can only announce itself, a leaked enrollment token is one query to find.
- The server holds nothing that lets anyone impersonate an agent. Database and backup compromise is an information leak, not an identity breach.
- Restarts, reschedules and sleep keep the identity. No approval queue churn from routine operations.
- Every block names the human who issued and approved the chain, verifiable with `openssl` and nothing else.
- The whole cryptographic stack is in the Go standard library; no third-party crypto to audit or pin.
- Algorithm migration is one rotation per chain.

### Negative

- Stock SPIFFE validators reject the blocks. Any component that wants to trust AuthChain blocks must use the AuthChain verifier library.
- ML-DSA client authentication in TLS 1.3 interoperates Go to Go only. Every endpoint that accepts agents needs L4 passthrough in front of a Go listener.
- Certificates, `EXTEND` payloads and request headers are kilobytes rather than hundreds of bytes.
- The private ML-DSA CA for the verifier's own certificate is a new operational component with its own root-rotation story.
- One identity per replica by design. Horizontally scaled consumers of the library need one chain per replica.
- Anyone with a genesis right in a tenant can halt one running agent by attempting a duplicate genesis (H7). The attempt is attributed by Origin.
- A thief who holds the chain when the owner's process dies for good keeps rotating with only soft signals watching.

### Mitigations

- The verifier library is the documented trust path; the agent library's documentation says not to wire a SPIFFE validator in front of the ledger lookup. A conformant leaf alternative is recorded below.
- The testbed carries an interop test and a negative test through a layer 7 terminator, so the passthrough rule is enforced by CI. The header-carried-certificate fallback is a middleware setting for a tenant that truly cannot pass TCP through.
- Size is bounded by cadence: metrics agents post every ten minutes.
- CA tooling and root rotation are a named follow-up design, with root rollover carried in `EXTEND` replies as the leading candidate.
- Operators retire chains on decommission; S1, S3, S4 and S5 remain for the owner-never-returns case.

## Zero Trust Alignment

IBM defines zero trust as "a security strategy for modern multicloud networks" that, rather than defending a perimeter, "enforces security policies on each individual connection between users, devices, applications and data" under the rule "never trust, always verify" ([IBM, What is zero trust?](https://www.ibm.com/think/topics/zero-trust)). The page names three principles shared by the established frameworks (Forrester, NIST SP 800-207, CISA's Zero Trust Maturity Model). AuthChain is a zero trust authentication scheme for non-human agents in exactly this sense: under chained authentication, continued access to a system depends on prior access to it, not on possessing a token at a given moment, and every connection is verified on its own. Each principle below is quoted from IBM's definition and followed by where the design enforces it.

### Continuous monitoring and validation

> "Users, devices and workloads must pass continuous, contextual authentication and validation to access any resources."

- **Every request is authenticated on its own.** The mTLS handshake proves possession of the head key and the `Chain-Sig` header binds that key to this method, path, body, host, time and nonce. There is no session that, once opened, is trusted thereafter.
- **The credential itself is re-validated every nine minutes.** Each `EXTEND` registers a new link in the chain with the chainauth service, which verifies the parent's signature, the hash link, the SAN and Origin, and the sequence before accepting it. An agent that stops extending becomes `stale` within the staleness window and a human decides.
- **Context travels with every registration.** Device facts (hostname, OS, agent version, source address, hardware-bound device fingerprint) arrive with genesis and every `EXTEND`, giving the soft signals (S1 to S11) the history they need to flag a new location, an odd cadence, an abnormal payload or an unusual hour.
- **Closed by default.** A `pending` chain serves no ordinary request until approved; a `halted` chain serves none until a human un-halts it. Access is granted per chain and withdrawn per chain.

### The principle of least privilege

> "Least privilege is about narrowing an activity's blast radius."

- **One identity per agent, never a pooled key.** Each metrics agent has its own chain and SPIFFE ID, so access is granted, observed, quarantined and revoked per agent. A halt affects exactly the one chain it names.
- **The verifier scopes every request.** The middleware hands the API the chain's tenant, agent, tier and issuer, and handlers take the tenant from there and nowhere else, so an agent cannot reach outside its own tenant whatever it puts in the request.
- **Bootstrap rights are tiered and bounded.** Single sign-on, workload identity and enrollment token carry different trust levels; the lower the tier, the more mandatory the approval. The enrollment token never reaches an agent, and every chain it mints carries its fingerprint, so its blast radius is one query wide.
- **Permissions lapse.** Every private key is live for one rotation. The genesis key dies within seconds of startup; the head key dies with the process; the twin's key is spent on its one legal move.

### Breach assumption

> "Zero trust enterprises operate on the assumption that hackers have already breached network resources."

- **A breached server yields no credentials.** The ledger holds public material only: certificates and hashes. A compromise of chainauth, its Postgres or its backups tells an attacker who runs what, and gives them nothing with which to act as any agent.
- **A breached agent is contained by the protocol, not by heuristics.** Assume an attacker with the agent's memory, its disk and perfect knowledge of the code. To keep acting as the agent past one rotation they must extend the chain, and so must the owner; the first time two different children of one parent reach the ledger (H1), or an old block reappears on the wire (H2, H3), or a request is replayed (H5), the chain is halted automatically and only that client loses access. A copied recovery twin can do one thing, announce itself (S1, S11), and that collides with the live head.
- **A breached bootstrap is attributed and bounded.** A stolen enrollment token mints chains that all wait in the approval queue (S8) and all carry its `token_fp`; a genesis against a live identity halts and attributes the attempt (H7).
- **Every data path is encrypted and authenticated.** TLS 1.3 with a hybrid post-quantum key exchange and post-quantum client authentication on every hop, with L4 passthrough so no intermediary terminates the handshake, and a private ML-DSA CA so the server's own identity cannot be forged by a quantum adversary.
- **Recovery assumes the worst.** After a point-in-time restore, every chain changed after the restore point is halted and re-enrolls, rather than trusting clients to fast-forward the ledger.

### What zero trust does not mean here

The design does not claim that a compromised agent is prevented from sending anything. It claims that a compromised agent cannot act silently for longer than one rotation, that the compromise is detected by a cryptographic collision the attacker cannot avoid, and that the response (halt this one chain, keep every other one running) is automatic. That is the zero trust posture: assume the breach, verify every connection, and keep the blast radius to one identity.

## Alternatives Considered

### A credential over a sliding window of recent blocks

**Rejected.** This is the shape other rotating-credential approaches take, and it exists to compensate for random bearer blocks with no hash link: it resists single-block exposure, implies continuous presence, and tolerates client and server drifting apart. The certificate design gets all three elsewhere (nothing secret crosses the wire, the issuer-signature chain proves presence, switch-on-acknowledgement removes drift), and a window would require several live private keys on the client, several lookups per request, and a server that retains exactly enough history to match any window position it accepts. Head only.

### Server-issued blocks

**Rejected.** A lost reply makes an honest retry look like theft and puts a secret on the wire at every rotation. The client mints the child and switches only on the acknowledgement.

### Re-enroll on restart instead of a recovery twin

**Rejected.** Pod reschedules are routine; re-enrolling would mint new chains constantly, flood the approval queue and hurt monitoring. Also rejected: a `RESUME` step under the bootstrap identity, because it puts the bootstrap credential at rest, which on the token tier is the static token this project removes; and the platform's own store (memory-backed volume plus re-enroll on reschedule), for the same churn.

### A library in every API talking to Postgres directly

**Rejected.** Every API becomes a ledger writer and intrusion detection is duplicated per deployment. One chainauth service and a thin middleware.

### SLH-DSA (FIPS 205) for signatures

**Rejected.** Also quantum safe, and on hash assumptions alone, but at level 3 a signature is 16 KB and signing takes seconds; it is not in the Go standard library and Go's TLS stack cannot use it for client authentication. It stays as the fallback if lattice assumptions weaken; the per-block algorithm identifier makes that migration one rotation.

### A classical public server certificate, or a hybrid reply signature

**Rejected.** A quantum forger of the server certificate could stand in the middle. A hybrid (classical server certificate plus a pinned ML-DSA key signing replies) closes the gap but adds a second server key and a reply signature to the protocol. A private ML-DSA CA with its root pinned in the agent library is fully quantum safe today.

### Drop TLS client authentication and carry the head certificate in a header

**Recorded, not adopted.** `Chain-Sig` already binds every request to the head key, so the chain, the ledger and every intrusion signal are unchanged; what is lost is handshake-level proof of possession and mesh-style integration. It is a middleware setting, kept for a tenant that can only terminate at layer 7.

### A SPIFFE-conformant leaf (drop `CA:TRUE` and `keyCertSign`)

**Recorded, not adopted.** The parent's ML-DSA-65 signature over the child remains, computed by the library over the child's DER instead of as X.509 chain validation; the hash link and the server checks are unchanged. What is lost is the "ordinary chain step" framing and library path validation as a cross-check. Revisit if a SPIFFE-aware proxy or mesh must consume the blocks directly.

### Halt as terminal, with forced re-enrollment

**Rejected.** Discards the chain's history and identity without adding safety, since every hard signal keeps watching after an un-halt.

### Approve before block #1

**Rejected.** Simpler, but the genesis key stays live for as long as the queue takes and the approver sees only the minting address. The agent `EXTEND`s at once on every tier; approval fields land on the first block minted after approval.

### Encoding the twin's role in the serial, or sharing the serial between head and twin

**Rejected.** Clever rather than clear, and sharing a serial clashes with RFC 5280's per-issuer uniqueness. The role and sequence live in the Chain extension; the serial is random.

### ASN.1 DER or protobuf for the Chain and Origin extensions

**Rejected.** DER is idiomatic but opaque in `openssl` output; protobuf is unusual inside a certificate. `key=value;` lists print readably today and compare byte for byte.

### Wait out the grace window before `ACTIVATE`

**Rejected.** Would delay every honest restart by up to two minutes to preserve a signal (the old head speaking after `ACTIVATE`) that H3 already covers. `ACTIVATE` inside the grace window is S10, an alert.

## Notes

- The interim OID arc `2.25.482060519` is a random 31-bit component because Go's `crypto/x509` rejects any extension OID component of 2^31 or more; a UUID-derived arc under 2.25 therefore cannot be used. Moving to a registered sub-arc is one rotation with the verifier accepting both arcs for 72 hours.
- Go 1.27 or later is the floor for both the agent library and the verifier.
- Chain status after genesis is `active` on single sign-on and on workload identity with the queue off, and `pending` on the token tier and on workload identity with the queue on.
- The example identity throughout is `spiffe://kubecost.io/acme-7f3a/prod-east-01`, chain `ch_7Q2k9`, head #1042.
- Companion documents: [ADR-002](002-threat-model.md) is the threat model (threats T01 to T31 against these boundaries, each tied to the signal that detects it). Not yet in this repository: the admin console and agent UX storyboards. The chainauth service API (verify, genesis, `EXTEND`, `ACTIVATE`, status, retire, halt, un-halt) is the next design artifact.
- Follow-ups: enforce the SPIFFE path alphabet on tenant and agent ids at genesis; register the arc and extension names in an `oid_section` for `openssl -text`; the private CA and root rotation design; the interop and negative TLS tests in the testbed.

## References

- IBM, What is zero trust?: https://www.ibm.com/think/topics/zero-trust
- NIST SP 800-207, Zero Trust Architecture: https://csrc.nist.gov/pubs/sp/800/207/final
- SPIFFE ID: https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md
- X509-SVID: https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md
- RFC 5280, Internet X.509 PKI Certificate and CRL Profile
- RFC 3339, Date and Time on the Internet: Timestamps
- FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA)
- FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)
- FIPS 205, Stateless Hash-Based Digital Signature Standard (SLH-DSA), considered and rejected
- FIPS 180-4, Secure Hash Standard
- draft-ietf-tls-mldsa, ML-DSA in TLS 1.3
- Go 1.27 `crypto/mldsa`, `crypto/mlkem`, `crypto/x509`, `crypto/tls`

## Change Log

| Date | Change |
|---|---|
| 2026-12-10 | Initial draft (v0.1) |
| 2026-12-14 | Review: every block an X.509 certificate with a client-generated key; head-only credential; client mints children; recovery twin; quantum-safe algorithm suite; chainauth service; SPIFFE conformance checked; un-halt continues the chain |
| 2026-12-15 | Review: interim OID arc; `EXTEND` hold on in-flight requests; L4 passthrough for ML-DSA client authentication; chainauth as the only author of Origin; approval fields land after approval; H7 one live chain per identity; H4 becomes S11, former H7 becomes S10; block #0 is an ordinary head |
| 2026-12-16 | Single sign-on tier takes an opaque provider assertion (OIDC first, SAML not precluded); device fingerprint composition |
| 2026-12-17 | Reformatted as ADR-001 for this repository; Zero Trust Alignment section added, mapping the design onto IBM's three zero trust principles; Retention section added, bounding certificate retention to the window instead of forever; terminology: "chain" replaces "stream" throughout (Chain extension, `chain_id`, `Chain-Sig`, chainauth) |
