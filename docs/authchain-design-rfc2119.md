> **Source.** Built from the Confluence page [AuthChain design](https://apptio.atlassian.net/wiki/spaces/Tempo/pages/2214003011/AuthChain+design), page version 19 (last updated 2026-12-16 19:18 UTC), including its six attached diagrams (`cert_anatomy.svg`, `cert_genesis.svg`, `cert_recovery.svg`, `client_chain.svg`, `auth_check.svg`, `auth_check_simple.svg`). The page body carries the marker "Draft v0.3". Extracted on 2026-12-17.

# Anatomy of a block

1. Every block MUST be one X.509 v3 certificate.
2. A block MUST be one of three kinds: the **head** (the ordinary case), the **genesis** block or the **recovery twin**.
3. The three AuthChain extensions MUST live under the interim arc `2.25.482060519`.
4. The permanent home of the AuthChain extensions SHALL be a sub-arc under IBM's private enterprise number `1.3.6.1.4.1.2`.
5. The children of the arc MUST be: `.1` Stream, `.2` Previous Block and `.3` Origin.
6. The Stream and Origin extensions MUST be UTF-8 `key=value;` lists.
7. The keys in the Stream and Origin lists MUST appear in a fixed order.
8. The Stream and Origin lists MUST contain no whitespace.
9. Inside a value, `=`, `;`, `%` and bytes outside printable ASCII MUST be percent-encoded.
10. Inside a value, no other byte MUST be percent-encoded.
11. `approved_at` MUST be an RFC 3339 UTC timestamp with seconds.
12. The Previous Block extension MUST be a raw 48-byte octet string.

## The head

13. The Serial Number MUST be a random 128-bit value and MUST be used for uniqueness only.
14. The block sequence MUST NOT be carried in the Serial Number; it MUST be carried in the Stream extension.
15. The Signature Algorithm MUST be ML-DSA-65 (FIPS 204, OID `2.16.840.1.101.3.4.3.18`).
16. The Issuer MUST be the parent's Subject.
17. The Subject MUST be `O = <tenant id>, CN = <agent id> #<seq>`, with an `R` suffix on the twin.
18. The verifier MUST check the Subject Alternative Name as the identity, not the Subject.
19. Not Before MUST be the mint time, and Not After MUST be Not Before plus eleven minutes (nine minutes of rotation plus two minutes of grace).
20. Validity MUST bound ordinary requests only; EXTEND and ACTIVATE MUST accept an expired block until the stream is stale.
21. A head and its twin MUST be minted together and MUST share Not Before and Not After.
22. The Subject Public Key MUST be an ML-DSA-65 key.
23. The head's private key MUST live in memory only, MUST NOT be written to disk, and MUST die with the process.
24. The server MUST check that the Issuer equals the stored head's Subject (the block's own Subject on genesis), that Not Before is within clock skew, and that the algorithm is allowed.
25. The Subject Alternative Name MUST carry the SPIFFE ID, MUST be critical, and MUST be identical on every block of the stream, twins included.
26. Basic Constraints MUST be `CA:TRUE` and MUST be critical.
27. Key Usage MUST be critical and MUST carry Digital Signature and Certificate Sign (`keyCertSign`).
28. Extended Key Usage MUST carry both TLS Web Client Authentication and TLS Web Server Authentication.
29. Each block MUST have its own Subject Key Identifier, the SHA-1 of its own public key.
30. The Authority Key Identifier MUST be the parent's Subject Key Identifier.
31. The server MUST check that the Subject Alternative Name equals the stream's SPIFFE ID, that `CA:TRUE` is set, that `keyCertSign` is present, and that the Authority Key Identifier equals the stored head's Subject Key Identifier (the block's own on genesis).
32. The Stream extension MUST carry `stream_id`, `seq` and `role`.
33. `role` MUST be `head` or `recovery`.
34. The server MUST check that `seq` equals the stored head's sequence plus one, that there is exactly one head and one recovery per `seq` (sequence 0 has no recovery), and that `stream_id` matches the TLS certificate's stream.
35. The Previous Block extension MUST be the SHA-384 of the parent certificate in DER form and MUST be critical.
36. The server MUST check that Previous Block equals the SHA-384 of the stored head.
37. The Origin extension MUST carry `bootstrap`, `token_fp`, `issued_by`, `approved_by` and `approved_at`.
38. `bootstrap` MUST be one of W3ID, workload identity or an enrollment token.
39. `token_fp` MUST be the first sixteen bytes of the SHA-384 of the credential that started the stream.
40. Origin MUST be written by streamauth at genesis.
41. The approval fields of Origin MUST be filled on the first block minted after approval.
42. After the approval fields are filled, Origin MUST be copied forward unchanged on every later block.
43. The server MUST check Origin byte for byte against the stream record.
44. A changed Subject Alternative Name or Origin on an EXTEND child MUST halt the stream (H6).
45. The Signature MUST be made with the parent's private key.
46. The server MUST verify the Signature with the stored head's public key.
47. The next head MUST be minted with its twin in the ninth minute of the previous head, and both MUST be sent in one EXTEND.
48. A block MUST become the head once the EXTEND acknowledgement arrives.
49. A head MUST be retired when the next head is accepted, or when its twin is activated after a restart.
50. The head key MUST be zeroed at rotation.
51. A retired head on the wire MUST be treated as H2.
52. Retired heads MUST be kept in Postgres for the 72 hour staleness window.
53. Block #0 MUST follow the same lifecycle rule as a head.

## Genesis

54. The genesis block MUST be self-signed: its Issuer MUST equal its Subject and its Authority Key Identifier MUST equal its own Subject Key Identifier.
55. The server MUST verify the genesis signature with the certificate's own public key.
56. The genesis block MUST NOT carry a Previous Block extension.
57. The server MUST require the Previous Block extension to be absent on sequence 0 and present on every other block.
58. The hash of the genesis certificate MUST be block #1's Previous Block.
59. At genesis the server MUST check that `seq` is 0, that the stream has no blocks yet, that `stream_id` is fresh, and that no live stream exists for the SPIFFE ID.
60. At genesis, `bootstrap`, `token_fp` and `issued_by` MUST be set.
61. `approved_by` and `approved_at` MUST be empty for as long as the stream is `pending`.
62. On W3ID, `approved_by` MUST be the W3ID identity and `approved_at` MUST be the genesis time.
63. At genesis the server MUST check that `bootstrap` matches how the genesis arrived and that `token_fp` matches a live token of the tenant.
64. streamauth MUST be the only author of Origin; the client MUST NOT compose it.
65. The genesis reply MUST return the canonical Origin string.
66. Once the approval queue clears the stream, the next EXTEND acknowledgement and the status call MUST return the completed Origin string.
67. The client MUST copy the Origin bytes returned by streamauth into every block it mints.
68. On every tier, the agent's first act MUST be EXTEND, before approval.
69. A `pending` stream MUST accept EXTEND and ACTIVATE and MUST refuse ordinary requests.
70. After genesis the stream status MUST be `active` on W3ID and on workload identity with the approval queue off, and `pending` on the token tier and on workload identity with the approval queue on.
71. A genesis for a `(tenant, agent)` that already has a live stream MUST be treated as H7: the genesis MUST be refused and the live stream MUST be halted at once.
72. The H7 finding MUST show the live head and the attempt's Origin (bootstrap, token fingerprint, issuer and source).
73. Replacing a stream on purpose MUST be done as retire, then genesis.
74. The genesis block MUST NOT have a recovery twin; the first twin MUST be #1R, minted with #1 at the agent's first EXTEND.
75. Block #0 MUST be retired when #1 is accepted, and its key MUST be zeroed.
76. On the token tier, the agent MUST delete the handed-over genesis file.
77. On W3ID, the genesis block MUST be minted by the user's own process after single sign-on, the key MUST NOT leave the laptop, and the stream MUST be auto-approved.
78. On workload identity, the genesis block MUST be minted by the agent itself presenting its platform token, the key MUST NOT leave the pod, and the approval queue is OPTIONAL per tenant.
79. On the enrollment token tier, CI/CD or an operator MUST mint block #0 and hand the block and its key to the agent once, as install-time configuration, and the approval queue is REQUIRED.

## The recovery twin

80. The twin MUST share with its head the parent, Issuer, Authority Key Identifier, Previous Block hash, SPIFFE ID, Origin, sequence number, Not Before and Not After.
81. The parent MUST sign both children.
82. The client MUST send both children in one EXTEND.
83. An expired twin MUST still activate.
84. The twin MUST have its own key pair and Subject Key Identifier, its own random serial, and `role=recovery` in the Stream extension.
85. The twin's private key MUST be the only key written to disk, MUST be written at mode 0600, and MUST be read only after a restart.
86. The twin's certificate and key MUST be written to disk before EXTEND is sent.
87. The server MUST store the twin as `pending` and MUST accept it only on ACTIVATE.
88. At EXTEND the server MUST check that the twin's `seq` equals the stored head's sequence plus one and that there is exactly one recovery per `seq`; at ACTIVATE it MUST check that the twin's state is `pending` and that its `seq` equals the current head's sequence.
89. The server MUST check that the twin's Previous Block equals the SHA-384 of the parent, and the parent MUST be the head at EXTEND time.
90. The server MUST verify the twin's signature with the stored head's public key at EXTEND time.
91. A pending twin presented on anything but ACTIVATE MUST receive a 401 and an intrusion finding (S11).
92. On ACTIVATE after a restart, the twin MUST become the head, the previous head MUST be retired, STREAM RESUMED MUST be logged, and the client MUST rotate at once.
93. Once the next head is accepted, the twin MUST be `void`.
94. A void twin on the wire MUST be treated as a fork.
95. Twins MUST be kept in Postgres for the 72 hour staleness window.

## The three kinds side by side

96. A retired or void certificate on any call MUST be treated as H2 and MUST halt the stream.
97. Requests signed by a retired head after its twin's ACTIVATE MUST be treated as H3 and MUST halt the stream.

## SPIFFE conformance

98. The SPIFFE ID MUST conform in full to SPIFFE-ID.md.
99. The scheme MUST be `spiffe`, and the ID MUST NOT carry a query or fragment.
100. The trust domain MUST be lowercase, MUST use only `[a-z0-9.-_]`, and MUST NOT carry userinfo, a port or percent-encoding.
101. The path MUST NOT contain empty segments, `.` or `..` segments, or a trailing slash, and its segments MUST use only `[a-zA-Z0-9.-_]`.
102. Tenant and agent ids MUST be generated from the path alphabet, and this MUST be enforced at genesis.
103. The verifier MUST compare the path byte for byte and MUST compare the scheme and trust domain lowercased.
104. A block MUST carry exactly one URI Subject Alternative Name and no other Subject Alternative Names.
105. The Subject MUST be present, and the Subject Alternative Name MUST be critical.
106. Key Usage MUST be present and critical and MUST set `digitalSignature`.
107. Extended Key Usage MUST set both `clientAuth` and `serverAuth`.
108. A block MUST set `CA:TRUE`, deviating from X509-SVID §4.1 and §5.2 by design.
109. A block MUST set `keyCertSign` and MUST NOT set `cRLSign`.
110. Every block MUST both authenticate and sign its child.
111. The server MUST NOT validate against a CA bundle; it MUST verify the parent's signature and the hash link, then look the certificate up by hash in the ledger.
112. The agent library's documentation MUST state that stock SPIFFE path validation (such as go-spiffe's `x509svid.Verify`) is not used and that trust comes from the ledger lookup.

# Client and certificate chain

113. Each block MUST be bound to its parent twice: the parent's private key MUST sign it (the parent is its Issuer) and the Previous Block extension MUST carry the SHA-384 of the parent certificate; both bindings MUST verify.
114. The SPIFFE ID MUST be `spiffe://<trust-domain>/<tenant-id>/<agent-id>` and MUST be the same on every certificate of the stream.
115. Every request MUST use a TLS 1.3 mTLS handshake with the head certificate.
116. Every request MUST carry a `Stream-Sig` header signed with ML-DSA-65 by the head key over `method || path || SHA-384(body) || host || time || nonce`.
117. The `Stream-Sig` header MUST carry `t` (the time), `n` (the nonce) and `sig` (the base64url of the ML-DSA-65 signature).
118. Every nine minutes the client MUST generate two ML-DSA-65 key pairs and mint two children of the current head: the next head and a recovery twin.
119. Both children MUST carry the same SPIFFE ID, `CA:TRUE`, eleven minutes of validity, a Previous Block equal to the SHA-384 of the current head, and the current head as Issuer, and both MUST be signed with the current head's key.
120. Both children MUST be sent to streamauth in one EXTEND call with the head hash and a proof signed by the head key.
121. The service MUST store the next head as `head` and the twin as `pending`.
122. The client MUST hold new requests between sending EXTEND and receiving the acknowledgement.
123. The client MUST retry the same EXTEND payload on no reply.
124. The client MUST switch to the new head on the acknowledgement.
125. Until the server acknowledges EXTEND, the current head certificate MUST stay in use.
126. On a 200 the client MUST switch atomically: load the new head certificate and key into the HTTP client, drop the old head key from memory, delete the old twin key from disk, and keep the old head and twin certificates as retired.
127. The previous twin MUST be kept on disk until the EXTEND acknowledgement.
128. The same pair of children sent twice MUST be treated as a retry, and the server MUST answer 200 again.
129. Any other child of the same parent, or any third child of one parent, MUST be treated as a fork.
130. After a restart the client MUST load the twin from disk, send ACTIVATE, become the head under the twin, and rotate at once.
131. A restart MUST NOT start a new genesis; the stream and its history MUST continue.
132. EXTEND MUST be `POST /streamauth/v1/extend` over TLS 1.3 with X25519MLKEM768, with the head as client certificate and a `Stream-Sig` header signed with the head key.
133. The EXTEND body MUST carry `stream_id`, `head_seq`, `head_hash` (the SHA-384 of the head certificate), `next_cert` (PEM), `recovery_cert` (PEM) and `proof` (the ML-DSA-65 signature by the head key over `head_hash || nonce || time`).
134. On EXTEND the server MUST check, in order: that the TLS certificate is the stored head, that `head_hash` matches it and that `proof` verifies with the head's public key; that for both certificates the Issuer signature verifies with the head's public key, Previous Block equals `head_hash`, `CA:TRUE` is set, the SPIFFE ID is the same, Stream `seq` equals `head_seq + 1`, and the roles are head and recovery; and that no other child of the head is recorded (else fork).
135. On a successful EXTEND the server MUST set the next head to `head`, the twin to `pending`, the previous head to `retired` and the previous twin to `void`, and MUST reply 200 with `head_seq`.
136. ACTIVATE MUST be `POST /streamauth/v1/activate` over TLS 1.3 with the recovery twin as client certificate and a `Stream-Sig` header signed with the twin key, and its body MUST carry `stream_id` and `recovery_seq`.
137. On ACTIVATE the server MUST check that the TLS certificate is a pending recovery for the stream and the twin of the current head, that the signature verifies with the twin's public key, that the time is fresh and that the nonce is new.
138. On a successful ACTIVATE the server MUST set the twin to `head` and the previous head to `retired`, MUST log STREAM RESUMED as alertable, and MUST reply 200.
139. A later request with the retired head, or with a void twin, MUST be treated as a fork.

# Credential check, detailed

140. The client MUST keep on disk the public head and recovery certificates, the recovery key at mode 0600, the retired certificates and the stream metadata; it MUST keep the head key in memory only.
141. The client's stream directory MUST be `~/.streamauth/streams/<stream_id>/` at mode 0700 and MUST hold `stream.json`, `head.crt`, `recovery.crt`, `recovery.key` and `retired/`.
142. `stream.json` MUST carry `stream_id`, `spiffe_id`, `tier`, `bootstrap`, `issued_by`, `verifier` and `head_seq`.
143. The credential MUST bind the head only.
144. The API's middleware MUST take the certificate from the handshake and the `Stream-Sig` header and MUST ask the streamauth service to verify them.
145. The service MUST hash the certificate with SHA-384 and look the hash up in Postgres.
146. The service MUST gate on stream status: `halted` MUST refuse every call, `held` MUST still serve requests, and `stale` MUST only notify.
147. The service MUST verify the `Stream-Sig` signature with the certificate's public key, MUST check that `t` is within the clock window, and MUST check that `n` has not been seen since the last extension.
148. The service MUST decide on the certificate's state.
149. A head with a good signature MUST be allowed; the service MUST attach tenant, agent, tier and issuer to the request context, touch `last_seen_at` and record the nonce.
150. A retired or void certificate, or a repeated nonce, MUST be treated as a suspected fork: the stream MUST be halted and an alert raised.
151. A pending twin outside ACTIVATE (with a finding, S11), an unknown certificate, a bad signature, or a time outside the clock window MUST receive a 401.
152. The API MUST receive the stream's tenant, agent, tier and issuer for its request context.
153. Handlers MUST take the tenant from the request context and from nowhere else.
154. One streamauth service MUST own Postgres and MUST serve genesis, EXTEND, ACTIVATE and verification.
155. Every API that accepts agents MUST run a thin middleware that does the mTLS handshake and calls the service.
156. APIs MUST stay stateless and MUST NOT write to the ledger.
157. L4 passthrough MUST sit in front of every API that accepts agents and in front of streamauth; the Go listener MUST terminate TLS itself and the load balancer MUST forward TCP.
158. A tenant that can only terminate at layer 7 MAY drop TLS client authentication and carry the head certificate in a header; this MUST be a middleware setting, not a protocol change.
159. Postgres MUST hold public material only: every certificate, two per rotation, with retired and void certificates kept for at least the 72 hour staleness timeout.
160. Private keys MUST NOT be stored anywhere on the server.
161. The `streams` table MUST carry `stream_id` (primary key), `tenant_id`, `agent_id`, `tier`, `issued_by`, `status` (`active`, `held`, `halted` or `stale`), `approved_by`, `approved_at`, `head_seq` and `last_seen_at`.
162. The `stream_certs` table MUST carry a primary key of (`stream_id`, `seq`, `role`), an indexed `cert_hash`, `cert`, `state` (`head`, `pending`, `retired` or `void`), `created_at` and `retired_at`.
163. Postgres MUST use synchronous replication.
164. After a point-in-time restore, streams changed after the restore point MUST be halted and MUST re-enroll.
165. The enrollment token MUST live in CI/CD or with an operator and MUST NOT live on an agent; the agent MUST receive only its genesis block.

# Credential check, simplified

166. The client MUST need no agent and no proxy: the streamauth library MUST run in-process, and requests MUST go straight to the service.
167. The service MUST count failures per stream and MUST rate-limit them.

# Algorithms

168. Every algorithm MUST be quantum safe.
169. The Issuer signature, the `Stream-Sig` header and the EXTEND proof MUST use ML-DSA-65 (FIPS 204).
170. `prev_hash`, `cert_hash`, the body hash and `token_fp` MUST use SHA-384 (FIPS 180-4).
171. TLS key exchange MUST use X25519MLKEM768 (hybrid, FIPS 203).
172. TLS client authentication MUST use the MLDSA65 signature scheme and MUST use TLS 1.3 only.
173. The verifier's own TLS certificate MUST be an ML-DSA-65 chain from a private CA whose root is pinned in the agent library.
174. All cryptography MUST come from the Go 1.27 standard library; third-party cryptography MUST NOT be used.
175. Each block MUST carry an algorithm identifier.
176. The testbed MUST include an interop test (Go client to Go verifier) and a negative test through a layer 7 terminator, and CI MUST enforce both.
177. The fallback of dropping TLS client authentication and carrying the head certificate in a header MUST NOT be adopted.

# Timing

178. Rotation MUST default to 9 minutes.
179. Grace MUST default to 2 minutes and MUST be added to rotation to give the certificate validity (11 minutes).
180. Staleness MUST default to 72 hours.
181. A stream with no EXTEND for the staleness window MUST be marked stale.
182. The staleness window MUST also be the minimum retention for retired and void certificates.
183. EXTEND and ACTIVATE MUST be accepted until the staleness window elapses, even on an expired certificate.
184. Rotation, grace and staleness MUST be configurable per tenant.

# Intrusion detection

185. Every signal MUST use data already in the ledger.
186. Halt MUST set the stream to `halted` and MUST refuse every call on it until a human un-halts it.
187. Alert MUST log a finding and notify, and MAY quarantine the stream as `held`.
188. A `held` stream MUST still serve requests, and its EXTEND and ACTIVATE MUST need approval.
189. A `stale` stream (S9) MUST only notify.
190. Only `halted`, and `pending` before approval, MUST refuse ordinary requests; a `pending` stream MUST still accept EXTEND and ACTIVATE.
191. Signal numbers MUST be H1 to H3, H5 to H7 and S1 to S11; there MUST be no H4.
192. After a halt, the same stream MUST continue; a halt MUST NOT lead to a new genesis.
193. A halt finding MUST show both sides of the collision.
194. A human MUST un-halt in one of two ways: resume with the head as recorded, or void the disputed generation so that the head rolls back to the fork's parent and the owner's process re-extends from its memory key or its recovery twin.
195. After an un-halt, every hard signal MUST keep watching, and a second use MUST halt the stream again with both findings attached.
196. H1: an EXTEND naming a parent that already has a different head child MUST halt the stream.
197. H2: a retired or void certificate on any call MUST halt the stream.
198. H3: requests signed by the old head after ACTIVATE made the twin the head MUST halt the stream.
199. H5: a nonce repeating within one generation MUST halt the stream.
200. H6: an EXTEND child whose Subject Alternative Name or Origin differs from the stream record MUST halt the stream.
201. H7: a genesis for a `(tenant, agent)` that already has a live stream MUST refuse the genesis and halt the live stream, and the finding MUST show the live head and the attempt's Origin.
202. S1: an ACTIVATE after hours of silence from an address, ASN or country the stream never used MUST alert, and MUST quarantine the stream on the token tier.
203. S2: more than N ACTIVATEs per stream per day MUST alert; N MUST default to 3.
204. S3: requests faster than the agent's 10 minute cadence, or in bursts, MUST alert.
205. S4: a payload size or shape outside the stream's own distribution MUST alert.
206. S5: requests at hours the stream has never been active MUST alert.
207. S6: many 401s against one stream or tenant MUST rate-limit and alert.
208. S7: two ACTIVATEs for one generation from different hosts MUST halt the stream once the second arrives.
209. S8: an enrollment token minting streams at an unusual rate MUST alert.
210. S9: no EXTEND for longer than 72 hours MUST mark the stream stale; humans MUST re-authenticate, agents MUST be notified, and nothing MUST be blocked until a human decides.
211. S10: an ACTIVATE arriving when the server accepted a request signed by the current head less than one grace window (2 minutes) ago MUST alert, with the last request's source attached.
212. S11: a pending recovery twin on anything but ACTIVATE MUST receive a 401 and a finding with the source attached, and S6 MUST rate-limit repeats.

# Resources

No protocol requirements were extracted from this section. It describes how the diagrams are kept and regenerated; see the question on it below.

# Questions

1. Statement 7: the fixed key order is not given in the text. Is it the order in which the example values on the page and in the diagrams list the keys (`stream_id`, `seq`, `role`; `bootstrap`, `token_fp`, `issued_by`, `approved_by`, `approved_at`), and should it be stated?
2. Statements 8 and 9: a space is a printable ASCII character, so it would not be percent-encoded under statement 9, yet statement 8 forbids whitespace. Is a space inside a value forbidden, percent-encoded, or stripped?
3. Statement 9: the hex digits of a percent-encoded byte can be upper or lower case, which affects a byte-for-byte comparison. Which case is canonical?
4. Statement 9: does "bytes outside printable ASCII" mean each byte of a multi-byte UTF-8 sequence is percent-encoded individually? If every non-ASCII byte is encoded, the encoded list contains only ASCII; is "UTF-8" in statement 6 then the encoding of the decoded values?
5. Statement 10: the source states the exclusion as "only ... are percent-encoded". Is the "only" a requirement (a conformant encoder MUST NOT encode other bytes) or a description of the chosen encoder?
6. Statement 11: does "UTC" require the `Z` designator specifically, or is `+00:00` also accepted? Are fractional seconds permitted or forbidden?
7. Statement 24: "algorithm allowed" implies a list of allowed algorithms, but statement 15 fixes ML-DSA-65 and statement 175 gives each block an algorithm identifier for migration. Is the allowed set exactly ML-DSA-65 today, and is it configurable?
8. Statements 24 and 147: the clock skew for Not Before and the clock window for `t` are not given. What are their values, and are they the same parameter?
9. Statements 24 and 36 against 89 and 92: on ACTIVATE the twin's Issuer and Previous Block point at the parent, while the stored head is the twin's sibling. Are the Issuer and Previous Block checks against "the stored head" applied only at EXTEND, and how are they applied at ACTIVATE?
10. Statement 38: the example value is `bootstrap=token`. What are the canonical wire values for the W3ID and workload identity cases?
11. Statement 66: the "status call" is not defined anywhere on the page. What is its endpoint and payload?
12. Statement 76: when exactly does the agent delete the handed-over genesis file? The source says the key is "useful for exactly one call", which suggests after the first EXTEND, but the timing is not stated.
13. Statements 122 and 125: the client diagram says both that the client holds new requests from sending EXTEND until the acknowledgement and that the current head "stays in use" until the server says yes. Is the head still used for requests already in flight only, or may new requests be sent on it?
14. Statement 134: the EXTEND check list in the client diagram does not include the byte-for-byte Origin check that statements 43 and 44 require at EXTEND. Is the diagram's list exhaustive, or should the Origin check be read into it?
15. Statements 132, 136, 141, 142, 161 and 162: are the endpoint paths, the client directory layout and file names, the `stream.json` fields and the Postgres table schemas normative, or are they illustrations in the diagrams?
16. Statements 146, 151 and 69: a `pending` stream refuses ordinary requests, but the status gate lists only `halted`, `held` and `stale`, and the 401 list does not mention `pending`. What response does an ordinary request on a `pending` stream receive?
17. Statements 158 and 177: the layer 7 fallback is described as a recorded middleware setting a tenant may use, and also as "not adopted". Is it permitted per tenant (MAY), or forbidden (MUST NOT)?
18. Statement 166: "no agent, no proxy" appears in the simplified diagram as a property of the client. Is it a requirement on the library design, or a description of the deployment?
19. Statement 173: the source marks the tooling and rotation of the verifier's own certificate as out of scope. Should the statement stay, given it cannot be verified within this design?
20. Statement 187: beyond S1 on the token tier, what decides whether an alert quarantines the stream: a per-signal rule, a tenant setting, or the human reviewing the finding?
21. Statement 188: when a `held` stream's EXTEND or ACTIVATE "needs approval", is the call refused, queued until approval, or accepted and flagged?
22. Statement 202: "hours of silence" has no threshold. What is it, and is it configurable?
23. Statement 203: statement 184 makes the three timing parameters configurable per tenant. Is the S2 threshold N also configurable per tenant?
24. Statement 204: is the "10 minute cadence" a fixed constant of the agent, or learned per stream?
25. Statements 205 and 209: "outside the stream's own distribution" and "an unusual rate" are not defined. What are the thresholds or the method?
26. The "Three kinds side by side" table, the three anatomy diagrams and the two credential-check diagrams restate most of the requirements in the surrounding text. I have stated each requirement once, at its first occurrence, and listed only the additions from the table and diagrams under their own headings. Do you want the restatements enumerated as well?
27. Resources section: the rules that diagrams are kept as code, that the `.py` is edited and never the `.gliffy`, and how to regenerate them are documentation-tooling requirements. Should they be included as statements, or stay out as unrelated to the protocol?
