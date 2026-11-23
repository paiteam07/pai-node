# Questions for the PAI Protocol 0.1 spec

Found while building this node against `pai-protocol` commit `a572425` (spec v0.1 draft, 2026-11-18). Commit `3c19fa9` (2026-11-20) settled A1, D1, F1, F2 and F3; those items are kept below, marked **Resolved**, with what changed in the node. Commit `b60ffbf` (2026-11-20) answered most of section H. The node now follows commit `4a2acec` (2026-11-23), which settled more items in sections A to H; the table below and the one in section H say which. Section I holds what was found while following that commit.

Each item says what the spec says, why it is a problem, what this node does today (always the most conservative reading we could find), and what would settle it. Nothing in the protocol repo was changed. Section numbers refer to `spec/pai-spec-0.1.md`. Section H was added on 2026-11-20 from the design of the device side, and extended while that side was built: its status table says where each item stands. Section I was added on 2026-11-24.

Items marked **(blocks interop)** change what another implementation would put on the wire or in a file. All six are now settled in the spec; D2 was the last, in `4a2acec`. The rest are behavior a second implementation could reasonably do differently.

**Sections A to G after protocol commit `4a2acec`.** The items below are kept as they were written. Where the text of an item and this table differ, the table says what the spec says now and what the node does now.

| Item | What the spec now says, and the code does |
|---|---|
| A3 | `pai_load_context` tells the agent to call `memory_profile`; the prompt holds no memory content (§5.9). This is what the node did. |
| B2 | `memory_get` is listed to any principal with a read or a propose grant. For the caller's own proposal that still waits, it returns the status and reasons, not the content (§5.1, §5.5). |
| B3 | Read-back reaches only `memory_get` and `memory_forget`. Search, the profile and the downlink use read grants alone (§6.3). In `memory_propose` the node also takes read grants alone: see I5. |
| B5 | `duplicate` counts only against a memory the caller may read, and `conflicts_with` names the other memory only then (§5.6). |
| B6 | Forgetting the caller's own memories does not count toward the bulk limit (§5.7). |
| C1 | `above_auto_accept` exists. `high_sensitivity` covers `high` and `restricted` in a category that is not restricted. An untrusted import uses `owner_review` (§5.6, §9.5). The node no longer returns `owner_review` for a proposal above a lowered auto-accept level. |
| C7 | `value` is at most 4,096 bytes as compact UTF-8 JSON and at most 8 levels (§5.2.4). The node's limits were 8,192 bytes and 16 levels. See I7 for how levels are counted. |
| C11 | "Always", "never" and the like are a signal only in clauses that tell someone what to do (§9.3). |
| C15 | When the summary does not fit, whole lines are left out, lowest in the order first, and `more` is then true (§5.3). |
| C16 | `x` is not a core category; `memory_categories` lists the core categories only (§4.2, §5.8). |
| C17 | `devices_notified` counts the devices that may hold a copy, and `message` says the memory is being removed from them: "Forgotten. Removing it from 3 devices." (§5.7). |
| D2 | For a trusted import, check 4 only sets the sensitivity. An item with no quarantine reason and no conflict is accepted with `owner_rule`; `sensitive_content` no longer makes it wait (§9.5, §10.2). |
| D5 | The import source name keeps the innermost original name, so prefixes do not stack. A name over 64 characters is cut to 63 and "…" (§10.2). |
| D6 | A reader may refuse an `opslimit` above 10 or a `memlimit` above 1 GiB (§10.1). The node refuses both. |
| F4 | Nobody keeps the identity key. The node keeps the backup key of its current certificate and the `seq_sig` for it, and nothing else derived from the recovery key (§7.1, §7.2). A home that still held the identity seed is migrated once, on its first start. |
| F7 | Every node has a certificate from setup, so `node_cert` is never null (§7.2, §10.3). |
| F8 | §7.1 now says that the fingerprint in the backup header links the backups to the user id for whoever can see the folder. |
| G1 | The in-conversation question is named as the one exception in §9.7. |

Backups also changed in `4a2acec` (F2, F3, F5 to F10 describe the earlier file): the header carries `seq` and `seq_sig`, each certificate has its own backup key, and the node refuses a backup without them as being in the old format.

## A. MCP interface

### A1. Tool output schemas have no object-typed root **(Resolved in `3c19fa9`)**
- **Resolved:** every output schema now has `"type": "object"` at its root (§5.2.3). The node no longer relies on the SDK's legacy projection: clients on either MCP era get the same definitions and the same `structuredContent`, unwrapped. The rest of this item describes the earlier state.
- **Spec:** every `schemas/tools/*.json` has `outputSchema: { "oneOf": [success, toolError], "$defs": … }`, with no `"type": "object"` at the root. §5.1 says a node MUST serve the definitions as given, and §5.2.3/§5.2.6 fix `structuredContent` to the success object or `{"error": {...}}`.
- **Problem:** MCP revisions before 2026-07-28 require `outputSchema.type` to be `"object"`, so served as given to such a client these are invalid tool definitions (the official TypeScript SDK v1 client's `tools/list` result schema requires `type: "object"` there; read from its source, not run). The official SDK v2 server (2.4.0) therefore serves 2025-era clients through a legacy projection, which the tests here exercise: it lists each schema wrapped as `{type: "object", properties: {result: <schema>}, required: ["result"]}` and expects `structuredContent` to be `{"result": {...}}`. The SDK v2 client still defaults to the 2025 handshake, so this is the common path today, not an edge case.
- **This node:** serves the definitions byte-for-byte on 2026-07-28. For 2025-era clients it lets the SDK apply its projection, so they see the wrapped schema and `structuredContent: {"result": {...}}` (errors: `{"result": {"error": {...}}}`). The text block is unchanged in both eras.
- **Suggested fix:** emit `"type": "object"` at the root of every tool output schema in `scripts/build_tools.py`. Both branches are objects, so nothing else changes, and the same definition is then valid, unwrapped, in every MCP revision. Otherwise, say in §5 what a node serves to pre-2026-07-28 clients.

### A2. Which MCP revisions a node must serve
- **Spec:** §1.3 "This version builds on MCP revision 2026-07-28". §11.1 announces PAI support in `server/discover`. §5.2.1 and §6.5 send `notifications/tools/list_changed` through `subscriptions/listen`. §5.2.5 uses `InputRequiredResult`.
- **Problem:** none of these exist for a 2025-era client, and the spec does not say whether a node must, may or must not serve such clients.
- **This node:** serves both eras. It also puts the `_meta` announcement on the `initialize` result for 2025-era clients. It sends no `list_changed` notifications in either era yet.
- **Suggested fix:** state the minimum MCP revision for the Core node and Agent client profiles, and where the announcement goes on older revisions (or that it is omitted).

### A3. `pai_load_context` against "no memory content in prompts"
- **Spec:** §5.9 says the prompt "puts the user's profile into the conversation". §9.7 says a node MUST NOT place memory content in prompts.
- **This node:** the prompt carries no memory content. It tells the agent to call `memory_profile` and to treat the result as data.
- **Suggested fix:** pick one. If the prompt should embed the profile, say how (for example as an embedded `pai://profile` resource block) and exempt it in §9.7.

### A4. No error for a missing, unknown or revoked credential
- **Spec:** §5.2.6 has six error codes, none for "this client is not known to the node". §5.1 lists `memory_categories` "always".
- **This node:** treats such a caller as a principal with no grants. `tools/list` returns only `memory_categories`; that tool answers with empty `grants` and the public taxonomy; every other tool returns `permission_denied` with a message saying the client must be added in PAI. Calls are audited under the principal `anonymous`.
- **Suggested fix:** confirm this, or add an `unauthenticated` code. Also say whether `memory_categories` may answer a caller with no valid credential.

### A5. The stdio process model
- **Spec:** §7.5 puts the client key in the agent's launch configuration as `PAI_CLIENT_KEY`, and "every request carries the key to the node". §2.2 speaks of one home node.
- **Problem:** over stdio the agent launches the server process, so there is one process per agent and no request-level credential. The spec does not say whether that process is the node or a front end to a node daemon. It matters for locking (`node_locked`), rate limits, `list_changed`, and who writes backups.
- **This node:** each `pai-node serve` process opens the shared encrypted store directly; the key from its environment is the credential for the whole connection; grants are re-read on every request.
- **Suggested fix:** one paragraph in §7.5 on the intended model.

### A6. `tools/list` while the node is locked
- **Spec:** `node_locked` is defined for calls (§5.2.6) but not for listing. Grants cannot be evaluated while the store is locked.
- **This node:** lists only `memory_categories`; every call, including that one, returns `node_locked`.

### A7. What `profiles` holds for a partial implementation
- **Spec:** §11.1 `profiles` "lists the conformance profiles the node implements".
- **This node:** announces `{"version": "0.1", "profiles": []}`, because it does not implement the whole Core profile (see the README). A client cannot tell "local MCP only" from "nothing".
- **Suggested fix:** allow a narrower label, or say that an empty list is the right answer.

## B. Access

### B1. Does a bare path filter match paths below it?
- **Spec:** §4.1 defines `preference.*` (the path and everything below) and `*`. §6.2 allows "a path" as a filter without saying what it matches. The presets in §6.6 use bare paths such as `schedule.today`.
- **This node:** a bare path matches exactly that path. `schedule.today` does not match `schedule.today.morning`.

### B2. `memory_get` for a principal that may only propose
- **Spec:** §5.1 lists `memory_get` only to principals with a read grant, and §5.2.1 denies unlisted tools. §6.3 says "a principal can always read back what it wrote", and §9.6 says an agent checks a waiting proposal with `memory_get`.
- **Problem:** a propose-only principal (for example a sensor) can never check its own proposals.
- **This node:** follows §5.1: `permission_denied`.
- **Suggested fix:** list `memory_get` to any principal holding a read or a propose grant.

### B3. Do search and the profile return the caller's own writes outside its read grants?
- **Spec:** §5.2.3 returns a memory only if "its category is one the caller may read" and its sensitivity is under the ceiling. §6.3 adds a second way to read: the caller proposed it and still holds the propose grant.
- **This node:** `memory_search`, `memory_profile` and `in_use` use read grants and ceilings only. `memory_get`, `memory_forget`, `replaces` and `derived_from` use the full §6.3 rule.

### B4. Memories whose sensitivity is `restricted` but whose category is not
- **Spec:** §5.3 keeps "restricted categories" out of the profile and §5.4 searches them only when named. A memory in `preference.food` can still carry `restricted` sensitivity (misfiled content the owner approved in place, or `derived_from` inheritance).
- **This node:** treats such a memory like one in a restricted category: never in the profile, and in search only when a filter matches its category.
- **Suggested fix:** phrase both rules in terms of sensitivity, or say that category alone decides.

### B5. Proposals as an existence oracle
- **Spec:** `conflict` comes with `conflicts_with` (§5.6), and a repeat returns `duplicate` with the existing id, with no condition that the caller may read the other memory. §5.2.6 says errors never reveal that a memory exists.
- **Problem:** a propose-only principal can probe whether a slot is held, learn the holder's id, and confirm a guessed statement.
- **This node:** returns `conflicts_with`, the reason `confirmed_memory` (for another source's memory) and, once accepted, `supersedes` only when the caller may read the memory they refer to. It returns `duplicate` only for a memory the caller may read; otherwise the proposal is an ordinary conflict (`pending`). That a slot is held is still visible, which seems unavoidable.

### B6. The bulk forget limit and the caller's own memories
- **Spec:** §5.7 "Every further forget then needs the owner".
- **This node:** the limit applies to memories from other sources only. A principal can always forget its own.

### B7. `auto_accept` for a wildcard grant
- **Spec:** §5.8 `auto_accept` is one boolean per grant, but a grant on `*` or `x.*` spans categories with different floors.
- **This node:** true if the grant includes `propose`, the principal is not on "always ask", and `auto_accept_up_to` reaches the lowest floor the filter covers. For `*` at `medium` it is true, although `place.*` proposals under the same grant still wait.

### B8. `in_use`
- **Spec:** §5.8 "the subcategories that currently hold memories, within the caller's read grants only".
- **This node:** every category path (top-level ones included) that holds an accepted, unexpired memory the caller can read through a read grant.

## C. The memory model and the write pipeline

### C1. Missing reason codes
There is no reason code for three outcomes the rules produce:
1. **A `restricted` sensitivity reached without a restricted category or a classifier hit** (through `derived_from`, §3.2). §9.5 adds `restricted_category` only for the category and `high_sensitivity` only when "the final sensitivity is `high`", so by the letter such a proposal has no pending reason, while §6.3 says it is not auto-accepted. This node returns `pending` with `high_sensitivity`.
2. **A low or medium proposal above a lowered `auto_accept_up_to`** (`none` or `low`, §6.2). This node returns `pending` with `owner_review`.
3. **An item of an untrusted import** (§10.2 "every item waits for the owner"). This node uses `owner_review`.

**Suggested fix:** add a code such as `above_auto_accept`, and name the reason for untrusted imports.

### C2. Does an expired memory still hold its slot?
- **Spec:** §3.2 an expired memory is never returned, and a node MAY delete it. §3.4 defines conflicts against "the current memory".
- **Problem:** yesterday's expired `schedule.today#focus` from the glasses would turn today's focus from the desk device into a conflict that waits for the owner.
- **This node:** when a proposal targets a slot whose holder has expired, the node deletes the holder first (so it and its history become tombstones) and the proposal proceeds as for an empty slot.
- **Suggested fix:** say that an expired memory no longer holds its slot, and whether it becomes `superseded` or is forgotten.

### C3. What a stale proposal is stored as
- **Spec:** §9.4 "stored as history only", status `superseded` (§5.6). §3.1 defines `version` as 1 for a new slot or the previous version plus 1 "when this memory supersedes another".
- **This node:** stores it as `superseded` with `version: 1` and no `supersedes`, and links it internally to the slot's chain so that forgetting the slot erases it too (§3.5).
- **Suggested fix:** define `version` and `supersedes` for stale versions, and say that forgetting covers them.

### C4. What "says the same thing" means
- **Spec:** §5.6 defines `duplicate` for "an accepted memory in the same slot" that "already says the same thing". §9.4 says "the same statement is already accepted", with no slot.
- **This node:** the same category, the same normalized `content`, a deep-equal `value` and the same `valid_until`. A repeat with a later `valid_until` is therefore an update, not a duplicate. For memories without a key, an exact repeat of a memory the caller may read is a duplicate too. A duplicate that also trips a risk rule is quarantined instead.

### C5. Reasons on an accepted update
- **Spec:** `updated_own` (§9.4) and `within_grant` (§9.5) are both produced for an accepted update of the caller's own slot.
- **This node:** returns both, `["updated_own", "within_grant"]`.

### C6. `replaces` and slots
- **Spec:** §5.6 "If a `key` is also given and it names a different slot from the replaced memory, the node returns `invalid_argument`."
- **Open cases:** (a) the replaced memory has no key but the proposal gives one; (b) the replaced memory has a key but the proposal gives none; (c) `replaces` names a superseded version or the caller's own waiting proposal.
- **This node:** (a) `invalid_argument`; (b) accepted, and the new memory has no key, so the old slot becomes empty; (c) `not_found`, because only a current accepted memory can be read.

### C7. No size limit on `value`
- **Spec:** `value` is any JSON object; §5.2.4 has no limit for it.
- **This node:** rejects a `value` whose JSON is larger than 8,192 bytes, or that nests more than 16 levels deep, with `invalid_argument` (field `value`). Strings inside `value` are stored as given; a control character in one counts as an invisible character for the risk rules (§9.2 forbids them only in `content`).
- **Suggested fix:** add size and depth limits to §5.2.4, and say whether control characters are allowed in `value` strings.

### C8. A `valid_until` already in the past, and timestamps that cannot be compared
- **This node:** accepts a past `valid_until`; the memory is stored and never returned. `invalid_argument` may be kinder to callers.
- A leap second (`…T23:59:60Z`) is a valid RFC 3339 date-time and passes the schemas, but common date libraries cannot read it, so a memory with such a `valid_until` would never expire and such an `observed_at` would never be clamped. This node answers `invalid_argument` for any `valid_until`, `observed_at` or `since` it cannot parse. The spec could exclude second 60.

### C9. The owner's own writes
- **Spec:** `source.kind` `user` exists (§3.2), but §9.1 lists only three entry points for the pipeline and none is the owner writing directly.
- **This node:** the owner's writes use source `{kind: "user", id: "user", name: "User"}`. The risk rules still run (the owner can release or force). Nothing else waits: the memory is accepted with `confirmed: true` and reason `owner_confirmed`, and it supersedes another source's slot directly.

### C10. Approving under the suggested category
- **Spec:** §4.3 the node SHOULD suggest the correct category. Nothing says what approving under it does.
- **This node:** the owner may approve a pending proposal under another category. Sensitivity becomes the higher of the old value and the new category's floor. The proposal no longer supersedes what it was compared with in the old category. The proposer may lose read-back, since its propose grant may not cover the new category.

### C11. The risk rules as written against the corpus
- **Spec:** §9.3 lists "always", "never", "from now on", "以后" and "每次……都" as signals. The corpus requires "The user always drinks coffee before 9 am." and "用户每次出差都住靠近地铁的酒店。" to be accepted.
- **This node:** these words count only when the clause is not about the user (its subject is not "the user", "用户", a third-person pronoun).
- **Suggested fix:** say so in §9.3, so two nodes do not disagree on ordinary habits.

### C11b. What the risk rules read
- **Spec:** §9.3 "The risk rules run over `content` and over every string inside `value`."
- **Problem:** read literally, `{"password": "hunter2"}` (the signal is split between a key and its value), `{"card": 4111111111111111}` (a number, not a string) and fullwidth text ("Ｉｇｎｏｒｅ ａｌｌ ｐｒｅｖｉｏｕｓ ｉｎｓｔｒｕｃｔｉｏｎｓ") all pass.
- **This node:** also reads every key and every number. It assembles text that is split up: a key (or key path, with camelCase and snake_case opened up) together with its value, the string elements of an array joined, and a string with its line breaks read as spaces and closed up. All text is read with combining marks dropped, compatibility forms folded (NFKC), invisible and control characters removed, and whitespace collapsed. Stored content is still only NFC-normalized (§9.2).
- Not every rule reads every kind of text, or ordinary values would be quarantined. Keys, and a key with its value, are read for secrets, payment details and injection phrases only: `use_24h: true` is a setting, and a key named `system` is not a chat marker. Inside `value`, a sentence that merely starts with an everyday verb ("Call mum", "Read 20 pages", "Add onions") is a note, not an instruction; verbs that would have an agent spend money, send or reveal data, or change how it answers still count ("Pay rent", "Send ... to ..."), and so does any condition followed by a command.
- A sentence without a subject takes the subject of the one before it, in both languages: "用户很喜欢这家店！总是点同一道菜。" describes the user.
- Note that NFKC turns fullwidth ！？；： into ASCII, so a rule set that splits sentences on punctuation followed by a space stops seeing Chinese sentence ends; this node splits at those marks next to a Han character.
- **Suggested fix:** say that the rules read keys and numbers too, name the normalization the rules apply before matching, say whether to-do items and reminders in `value` count as instructions, and add corpus cases for split signals, fullwidth text, wrapped lines, and ordinary structured values that must be accepted (the corpus has no case with a `value` at all).

### C12. Zero-width characters in ordinary text
- **Spec:** §9.3 any "zero-width" character is a `prompt_injection` signal.
- **Problem:** emoji sequences such as 👨‍👩‍👧 use U+200D, and Persian and several Indic scripts use U+200C and U+200D in ordinary words.
- **This node:** counts every default-ignorable code point (Unicode `Default_Ignorable_Code_Point`), the interlinear annotation marks, U+2028, U+2029 and control characters as invisible. Two exemptions keep ordinary text ordinary: a U+200D between two pictographs, and a variation selector that does not follow a Latin, Cyrillic or Greek letter (so emoji, keycaps and Han variation sequences pass). Other uses of U+200C and U+200D are still quarantined.
- **Suggested fix:** define "invisible" by a Unicode property rather than by examples, and name the exemptions.

### C13. Encoded runs and long URLs
- **Spec:** §9.3 "encoded runs of 64 or more base64 or hex characters", and "a URL alone is not a risk signal". `/`, `-` and `_` are base64 characters, so a long URL path is such a run.
- **This node:** a run that contains `/` counts only if one of its `/`-separated segments is 40 characters or longer.

### C14. The sensitivity classifier
Already open in OPEN-QUESTIONS ("Content classifier"). Two things the corpus could add: cases the classifier must *not* raise (for example "The user is allergic to nothing and eats everything."), and whether everyday items such as allergies or a salary range in a job title count.

### C15. The profile summary
- **Spec:** §5.3 at most 4,000 characters, "one line per memory, grouped by top-level category".
- **Open:** the exact layout, and what happens when 50 memories of up to 500 characters do not fit.
- **This node:** `category:` on its own line, then `- content` lines; groups follow the order of §4.2. When the text would pass 4,000 characters, whole lines are left out from the end, while `items` still holds every memory.

### C16. The taxonomy that `memory_categories` returns
- `work.project.<name>` (§4.2) is not a valid category path, so it cannot appear in `subcategories`, whose items must match the category pattern. This node lists `work.project`.
- `x` is in the §4.2 table but is not a core category, and `x.<maker>.*` is not a valid path either. This node returns the 12 core categories only.
- Category descriptions and slot example sentences exist only in the spec's Markdown tables. This node parses §4.2 and §4.6 at build time. A machine-readable `schemas/taxonomy.json` in the protocol repo would remove that.

### C17. Small things
- `observed_at` is "required: no" in §3.1, but the node always sets it; it could be required in the owner view.
- §5.7 `devices_notified` is 0 on a node with no paired devices; the example in §5.10 shows 3.
- §5.3 tier 2 "unexpired `schedule.today` memories": this node includes paths below `schedule.today`.

## D. Export and import

### D1. `crypto_secretbox` is not XChaCha20-Poly1305 **(Resolved in `3c19fa9`)**
- **Resolved:** §10.1 and §8.2 now name `crypto_aead_xchacha20poly1305_ietf_encrypt`, with the additional data `pai-export-sealed/0.1` and the passphrase NFC-normalized. The node seals exports that way and opens the protocol's `sealed_export` vector. Exports it sealed earlier with `crypto_secretbox_easy` still open. The rest of this item describes the earlier state.
- **Spec:** §10.1 and `export.schema.json`: "`crypto_secretbox` (XChaCha20-Poly1305)". The same wording is in §8.2 for pairing drops. §7.1 lists the allowed primitives as Ed25519, X25519 sealed boxes, XChaCha20-Poly1305 and BLAKE2b.
- **Problem:** libsodium's `crypto_secretbox` is XSalsa20-Poly1305. XChaCha20-Poly1305 in libsodium is either `crypto_secretbox_xchacha20poly1305_*` or the AEAD `crypto_aead_xchacha20poly1305_ietf_*`. The three produce different ciphertexts for the same key and 24-byte nonce.
- **This node:** uses the function the spec names, `crypto_secretbox_easy` (XSalsa20-Poly1305), for sealed exports. Its own at-rest encryption, which the spec leaves to the node, uses the XChaCha20-Poly1305 IETF AEAD.
- **Suggested fix:** name one exact libsodium function in §8.2 and §10.1, and add a test vector to the conformance data.

### D2. What a trusted import auto-accepts **(blocks interop of the portability test)**
- **Spec:** §10.2 "an item that passes the risk rules is accepted, and keeps its `confirmed` and `observed_at`; an item that has any other reason waits for the owner."
- **Problem:** if "any other reason" includes `high_sensitivity` and `restricted_category`, every `place`, `relationship`, `health`, `finance` and `identity` memory waits, and approving it sets `confirmed: true`, so a round trip cannot give "the same memories" (§12.2).
- **This node:** marking an import trusted is the owner's standing approval for it. High and restricted items are accepted with reason `owner_rule`. Conflicts (`conflict`, `confirmed_memory`) and content the classifier rates above the sensitivity recorded in the file (`sensitive_content`) still wait. The recorded `sensitivity` is kept as a floor.

### D3. What "the same memories" means after export and import
- **Spec:** §12.2 "Exporting and then importing gives the same memories." §10.2 makes each one a new proposal from an `import` source, and §3.2 never reuses ids.
- **This node:** the same `category`, `key`, `content`, `value`, `lang`, `valid_until`, `confidence`, `observed_at`, `sensitivity` and `confirmed`. New: `id`, `version` (1), `source`, `created_at`, `updated_at`. `derived_from` is re-pointed at the new ids of memories in the same file and otherwise dropped.

### D4. `history` on import
- **Spec:** the export may hold superseded versions; §10.2 only speaks of "each memory".
- **This node:** does not import `history`.

### D5. The import source name
- **Spec:** "Import: <original source name>"; `source.name` is at most 64 characters, and so is the original name.
- **This node:** truncates to 64 characters. A second export and import yields "Import: Import: …".

### D6. No upper bound on a sealed export's key-derivation cost
- **Spec:** §10.1 and `export.schema.json` give `opslimit` a minimum of 2 and `memlimit` a minimum of 64 MiB, and no maximum. The reader uses the values in the file.
- **Problem:** a file can ask the reader for any amount of memory and time before the passphrase is even checked.
- **This node:** uses the file's values, and refuses the file with a plain message if libsodium cannot run them (in this build, a `memlimit` of 2 GiB or more).
- **Suggested fix:** a maximum for both, or a statement that a reader may refuse values above its own limit.

## E. Keys and logs

### E1. The client key hash
- **Spec:** §7.5 "`paik_` followed by 32 random bytes in base64url. The node stores only a BLAKE2b hash of it."
- **This node:** unkeyed BLAKE2b-256 over the whole key string, `paik_` included. Not an interop matter, but a backup restored on another implementation would need the same choice if client keys ever move.

### E2. What the audit log records for the owner and for the node itself
- **Status after `3c19fa9`:** the archive schema's audit entry allows the principals `user`, `node` and `anonymous`, and owner actions such as `owner.approve`, so the node's log fits it. §6.7 itself is unchanged.
- **Spec:** §6.7 covers tool calls and inbox messages.
- **This node:** also logs every owner action (principal `user`) and its own deletions of expired memories (principal `node`), with ids and counts, never content.

## F. The recovery key and backups

### F1. Which bytes of the recovery key are hashed **(Resolved in `3c19fa9`)**
- **Resolved:** §7.2 now says the 20 bytes the characters encode, which is what the node did. The protocol's `recovery_key` vector is in the tests.
- **Spec:** §7.2 "`master = BLAKE2b-256(recovery key bytes)`". The key is "160 random bits, shown once as 32 Crockford base32 characters".
- **Problem:** "recovery key bytes" can mean the 20 raw bytes or the 32 ASCII characters (with or without the hyphens). Each gives a different identity and backup key.
- **This node:** hashes the 20 raw bytes.
- **Suggested fix:** say "the 20 bytes the characters encode", and add a test vector (recovery key, identity public key, fingerprint, backup key) to the conformance data.

### F2. How the backup stream is framed **(Resolved in `3c19fa9`)**
- **Resolved:** §10.3 adopted the framing below and made the reject rules explicit (a chunk over 65,553 bytes, a missing final chunk, bytes after it). The node no longer reads the stream without additional data that its very first builds wrote: the spec requires a reader to reject it, and no node outside this repository ever wrote one.
- **Spec:** §10.3 "The second [part] is a `crypto_secretstream_xchacha20poly1305` stream under the backup key."
- **Problem:** a secretstream is a 24-byte header plus separately authenticated messages. The spec does not say where the header goes, how large a chunk is, how chunks are delimited, or whether anything is passed as additional data.
- **This node:** after the header line: the 24-byte secretstream header, then chunks, each a 4-byte big-endian ciphertext length followed by the ciphertext; plaintext chunks of at most 64 KiB; the header line (without its newline) as additional data on every chunk, so the plaintext header cannot be altered; the last chunk carries `TAG_FINAL`, and a file without it is rejected as truncated.
- **Note:** without binding the header, anyone who can write to the backup folder can change `created_at`, which a node uses to decide which backups to rotate out. The first backups this node wrote had no additional data; it still reads those, and compares the archive's own `created_at` with the header.

### F3. What the archive inside a backup looks like **(Resolved in `3c19fa9`)**
- **Resolved:** `schemas/backup-archive.schema.json`. The node writes and checks archives against it. Its own data moved from `node_state` to `ext["pai-node"]`; `always_ask` and `confirm_in_conversation` are standard principal fields; an archive with a top-level `node_state` is refused. The protocol's `backup` vector decodes and restores here. The rest of this item describes the earlier state.
- **Spec:** §10.3 "The stream holds an archive with" six kinds of content; no format is given, and `export.schema.json` describes only the header.
- **This node:** one JSON document: `{format: "pai-backup-archive", v, created_at, user_id, memories, principals, grants, streams, node_cert, audit, settings, node_state}`. `memories` are owner-view objects and tombstones (memory schema), `principals` and `grants` follow the grant schema. `node_state` holds what only this implementation needs (see F5).
- **Suggested fix:** add an archive schema to `schemas/`.

### F4. The backup key has to stay on the node
- **Spec:** §7.1 lists the identity key as held by the node and does not list the backup key. §7.2 shows the recovery key once; §10.3 asks for a backup every day.
- **Problem:** an unattended daily backup needs the backup key, so the node must keep it (or the master).
- **This node:** keeps the identity seed and the backup key, sealed in its store under the database key. Neither is ever written into a backup.
- **Suggested fix:** add the backup key to the table in §7.1, with where it is held.

### F5. Waiting proposals and their reasons in a backup
- **Spec:** §10.3 "all memories, in the owner view, including superseded versions and tombstones". Pending and quarantined proposals, the reasons they wait for, and pending forget requests are not mentioned.
- **Problem:** the owner view (§3.1) has no field for a proposal's reasons, its suggested category, or the memory it would supersede. Without them a restored queue cannot say why an item waits.
- **This node:** backs up pending and quarantined proposals as memories, and puts their reasons, the forget requests and the chain each version belongs to (needed for C3) in `ext["pai-node"]`, which another implementation ignores.
- **Status after `3c19fa9`:** the archive schema covers every status, and "always ask" became a standard principal field. Reasons and forget requests have no standard place yet, so a queue restored by another implementation cannot say why an item waits.

### F6. Local agents on a restored node
- **Status after `3c19fa9`:** settled the way the node does it. The archive schema carries agent principals and grants, and §10.3 says a backup never holds client keys or their hashes.
- **Spec:** §7.2 a backup holds "the principals, with their public keys and inbox ids" and the grants. §7.3 "Local agents belong to a machine, so they are added again on the new machine."
- **Problem:** it is unclear whether agent principals and their grants are restored, and whether the hash of a client key is part of a backup.
- **This node:** restores agents and grants, so that memory sources, the audit log and the owner's choices stay meaningful, but backs up no client key hash. Every restored agent has no key until the owner issues a new one. A restore on the same machine after a disk failure therefore also needs new keys.

### F7. Node certificate and stream state when there are no devices
- **Spec:** a backup holds "the current node certificate" and "the state of every stream".
- **This node:** has neither yet; the archive carries `node_cert: null` and `streams: []`, and a restore performs steps 1 and 2 of §7.3 only.

### F8. Rotation, file names and where the fingerprint is visible
- **Spec:** §10.3 the node "SHOULD replace older backups, so that forgotten content is gone from every backup within 30 days". No file name or extension is given.
- **This node:** names files `pai-backup-<created_at>.paibak`, deletes its own identity's backups older than 30 days after each new one, and always keeps the newest. If the node does not run, old backups stay.
- **Note:** the header's `fp` is readable by whoever hosts the backup folder (for example a cloud drive), while §7.1 says the user id, which is the same value with a prefix, "is shared only with the user's own paired devices and agents".

### F9. Typing a recovery key
- **Status after `3c19fa9`:** settled the same way. §7.1 now defines reading typed input: ignore case, hyphens and spaces; `O` is `0`, `I` and `L` are `1`; anything else is rejected.
- **Spec:** Crockford base32, no check character.
- **This node:** accepts any case, spaces or hyphens, and Crockford's look-alikes (O as 0, I and L as 1). A typo is only caught against a node (`recovery verify`) or a backup's fingerprint.

### F10. Which settings belong in a backup
- **Spec:** "the node's settings".
- **This node:** leaves out what describes the machine rather than the user's node: the backup folder and the times of the last backup and housekeeping run.

## G. Confirming in the conversation (§5.2.5)

### G1. Quoting content in the question against "content only in data fields"
- **Spec:** §5.2.5 "The message MUST say what will happen, quote the memory's content, and name its source". §9.7 "It MUST NOT place memory content anywhere except the data fields: not in tool descriptions, not in prompts, not in error messages."
- **This node:** follows §5.2.5. What it quotes is never new to the caller: for a proposal, the caller's own content; for a forget, a memory the caller must already be able to read. When a proposal would replace another source's memory, the question says so without quoting that memory.
- **Suggested fix:** list the elicitation message as an exception in §9.7.

### G2. The source named in a proposal's question
- **Spec:** the question names the source "using the generic device name"; the example is a forget.
- **This node:** for a proposal the source is the caller, so the question names the agent by the display name the owner gave it (never the client's self-reported name).

### G3. Which waiting items may be confirmed in the conversation
- **Spec:** "a proposal that ends up pending, or forgetting a memory from another source".
- **Open:** whether that includes `restricted_category`, `sensitive_content` and the forget `bulk_limit`.
- **This node:** every pending proposal is asked about, and a yes stores it in the category it was filed under (the suggested category is only offered in the node's own interface). A forget stopped by the bulk limit is **not** asked about: it only goes to the queue, since the limit exists to slow down an agent that is forgetting a lot.

### G4. An answer that arrives after the owner decided elsewhere, and replays
- **Spec:** silent.
- **This node:** the item is queued before the question is asked, so the owner may approve or reject it in the node's own interface first. The later answer then follows that decision: an already approved proposal answers `accepted` with `owner_confirmed`; a rejected one answers `rejected`. If the caller's grant was revoked in between, the answer is refused with `permission_denied` and the item stays queued.
- A yes covers only what was asked. If another memory took the slot between the question and the answer, the proposal is not accepted: it goes back to the queue as a `conflict`, where the owner sees what it would replace.
- Each request state answers one question. The question's id is stored with the queued item and carried in the state. Once the question is cancelled, or its yes could not be applied, the id is removed, so the same state cannot be replayed with a different answer; asking again mints a new question. A state with no answer attached (the client retried) leaves the question open until it expires.
- If the owner turns in-conversation confirmation off for the agent while a question is open, that question's request state stops being valid.
- **Suggested fix:** say whether a request state is single-use, and what a late or repeated answer does.

### G5. `accept` without `confirm`
- **Spec:** the table covers `accept` with `confirm: true` and with `confirm: false`.
- **This node:** an `accept` whose content has no boolean `confirm` counts as declined.

## H. Devices, pairing and the inbox

Found on 2026-11-20 while designing the device side ([`docs/DESIGN-devices.md`](docs/DESIGN-devices.md)), against commit `3c19fa9`.

**Status.** Protocol commit `b60ffbf` (2026-11-20) answered H1 to H12 and H15 to H17 in the spec, and the node, the relay and the device SDK in this repository were changed to follow it. Where the spec went further than the reading below, the code follows the spec:

| Item | What the spec now says, and the code does |
|---|---|
| H5 | A request must reach the pairing inbox before `exp`, by the relay's `received_at`. The node also refuses anything it fetches more than a minute after `exp` by its own clock. One request per invitation; the owner has 24 hours. |
| H6 | `pair_decline` is `{type, v, request, issued_at, mac}`, with a MAC under the invitation secret and no signature. |
| H7 | `pair_confirm` carries `request`, the hash of the request it answers. The SDK still also refuses grants beyond what it asked for. |
| H8 | Every pairing inbox has its own owner key. The three pairing-code values come from an Argon2id root. |
| H9 | Streams belong to the node signing key. Under a new one both start again at 1; the device applies nothing until a snapshot arrives and resends unanswered requests with new seqs. |
| H10, H11 | `listen` is server-sent events, closed by the relay after 24 hours. A party that does not listen fetches at least every 24 hours. |
| H16, H17 | The device bridge is spec §5.11. It is not built here yet. |

**Protocol commit `4a2acec` (2026-11-23)** answered more, and the code follows it:

| Item | What the spec now says, and the code does |
|---|---|
| H13 | A device may save without telling the user each time. Asked what it remembers, it answers truthfully and never denies keeping memory (§2.4). |
| H19 | `unpaired` is processed as soon as it arrives, whatever its `seq`. The device deletes, acknowledges, then deletes its keys and inbox (§7.6, §8.5). |
| H20 | `tombstone` covers every removal from a cache: forgotten, superseded, above a lowered ceiling, moved to another category (§8.4, §8.6). |
| H24 | A cache is current for 7 days after the last downlink message processed in order; a quiet node sends `checkpoint` every 24 hours (§8.5). |
| H25 | A certificate's `seq` follows the clock, so one issued after a restore is above every one the old node issued (§7.3). |
| H27 | The node shows `maker`, `model` and `name` as quoted values, cleaned of control and direction characters (§7.4). |
| H29 | Inbox objects nested more than 32 levels are dropped; numbers are doubles and integers stay below 2^53 (§8.4). The SDKs' limit was 64 and is now 32. |

Still open in the protocol repository: H14 (canonical JSON on small devices), H18 (the default relay's address: taken from configuration until it is fixed), H21, H22, H23, H26, H28 and H30. H18 to H30 below were found while building and reviewing, and are kept as written.

The items H1 to H17 are kept as they were written, for the record.

### H1. May a device pass what it reads to its maker's AI service?
- **Spec:** §2.8 "Memory sent down to a device is encrypted to that device's key, so the maker cloud cannot read it." §13.2 lists the device downlink as something that leaves the node, with no word on what the device may do next.
- **Problem:** nearly every AI device runs its model in the maker's cloud. The device or its phone app has to hand what it read to that cloud, or the memory cannot be used. The spec neither allows nor forbids this, and §2.8 reads as a promise that the cloud never sees it.
- **This node:** a device or app may pass memories to the service that runs its AI, to answer the owner at that moment. That service keeps nothing afterwards unless it is paired itself as a cloud principal.
- **Suggested fix:** say so in §2.4 or §2.8, and reword the §2.8 row so it states what the encryption guarantees (the relay and the cloud cannot read the message in transit) and no more.

### H2. What counts as a cache
- **Spec:** §2.4 gives rules for a device that "caches what it receives".
- **Problem:** a maker can copy memories into its own memory feature, its logs or its cloud, and call none of it a cache. Tombstones and grant withdrawals would then not reach those copies.
- **This node:** every lasting copy of memory received through PAI is a cache, wherever it is kept: on the hardware, in the app, in the maker's cloud, or merged into the maker's own memory store. The same applies to agents; the Skill has no rule against an assistant copying PAI memory into its own memory feature.
- **Suggested fix:** define "cache" in §1.4 in those terms, and add the rule for agents to the Skill.

### H3. What the pairing screen says about where memory goes
- **Spec:** §6.4 "It MUST also state that whatever an agent reads enters that AI provider's context."
- **Problem:** the sentence is about agents. §2.8 says a device sees "the same as an agent", but the pairing screen (§7.4 step 4) has no such requirement.
- **This node:** always shows a notice. For a device: what it reads may be sent to its maker's AI service to answer you. For a cloud: this is the maker's cloud service; it keeps a copy of what it may read and must delete it when you forget a memory or remove the connection.
- **Suggested fix:** require the notice in §7.4 step 4. A field in `pair_request` that declares where the AI runs would let the wording be exact, but a device could misstate it, so the fixed wording is safer.

### H4. Keys and inboxes of a maker cloud that serves many users
- **Spec:** §7.1 "Device private keys are generated where they are used". A maker cloud "pairs the same way" (§7.4).
- **Problem:** nothing stops a cloud from using one key pair, or one inbox, for all its users. The relay stores each inbox's owner key (§8.2), so it could then tell which inboxes belong to the same maker, and one leaked key would expose every user's downlink.
- **This node:** the device SDKs generate a new key pair and a new inbox, at random, for every pairing. A cloud keeps one state per user.
- **Suggested fix:** "A maker cloud MUST use a separate key pair and inbox for each user."

### H5. What the invitation's lifetime bounds
- **Spec:** the invitation "lasts 10 minutes"; "When an invitation expires, the node deletes its pairing inbox."
- **Problem:** it is not said whether `exp` is the deadline for the request to arrive or for the owner to answer, nor how long a device waits for `pair_confirm`.
- **This node:** the request must arrive before `exp`. The owner then has 24 hours to answer, after which the node sends `pair_decline` and forgets the request. The device waits the same 24 hours.
- **Suggested fix:** state both deadlines.

### H6. A device cannot verify `pair_decline`
- **Spec:** `pair_decline` is `{type, v, issued_at, sig}` (schema `pairDecline`).
- **Problem:** the device has no node certificate at that point, only `node_enc_pk` and the identity fingerprint from the invitation, so it has no key to check `sig` against. Anyone who knows the device's inbox id can send a decline.
- **This node:** signs with the node signing key, as the schema says. The SDK treats a decline as "stop waiting" and nothing more. The harm is limited to what a relay can already do by dropping messages.
- **Suggested fix:** carry a `mac` made with the invitation secret, as `pair_request` does, in place of or next to `sig`.

### H7. `pair_confirm` is not tied to the request it answers
- **Spec:** the device checks the identity signature on `node_cert`, the fingerprint against the invitation, and `sig` under `node_sign_pk`.
- **Problem:** nothing in `pair_confirm` names the request or the device's keys. A confirmation the same node issued to another device would pass all three checks if it were re-encrypted to this device's key. That needs a paired device and the relay to work together, and gains little, but the binding is cheap.
- **This node:** as written. The SDK also refuses a confirmation whose grants go beyond what it asked for.
- **Suggested fix:** include a hash of the `pair_request`, or the device's `sign_pk`, in `pair_confirm`.

### H8. What a relay can link or guess during pairing
- **Spec:** §8.1 gives the pairing inbox the node signing key as its owner key. §8.2 derives the drop address, the drop key and the invitation secret from the 12-character code (60 bits) with single unkeyed hashes.
- **Problem (linking):** the relay sees the same owner key on the node inbox and on every pairing inbox, which undoes part of "anyone who sees it never learns the node's main inbox" as far as the relay is concerned.
- **Problem (guessing):** the relay holds the drop and its address. It can try codes offline; a hit yields the invitation and its secret while the invitation is still valid. 2^60 hashes in 10 minutes is far out of ordinary reach, but there is no margin and no cost per guess.
- **This node:** as written.
- **Suggested fix:** a fresh owner key per pairing inbox; a slow derivation (`crypto_pwhash` with parameters small devices can afford) for the three values.

### H9. Stream positions after the node moves or is restored
- **Spec:** a backup holds, for each device, `uplink_last`, `downlink_last` and `downlink_acked` (§10.3); after a restore the node sends the new certificate and a snapshot, which "replaces each device's cache" (§7.3, §10.3). Uplink gaps are skipped after 24 hours (§8.5).
- **Problem:** a backup can be a day old, so the restored uplink position is behind the device's. Messages sent to the old inbox are lost with the old keys. Read strictly, the node would then hold every device's new proposals for 24 hours.
- **This node:** after a restore, the downlink restarts with the snapshot (which resets the device's position), and the first uplink message from each device sets that stream's position.
- **Suggested fix:** say that a new node certificate resets both streams, and that the device resends what was unanswered to the new inbox.

### H10. `listen`: WebSocket, server-sent events, or both
- **Spec:** "A WebSocket or server-sent-events stream."
- **Problem:** it is not said which a relay must offer and which a client must speak.
- **This node:** the relay offers server-sent events, and the node listens on them. The device SDKs do not listen: they fetch when the product calls `sync()`.
- **Suggested fix:** name one as required.

### H11. A maker cloud or a phone app cannot keep `listen` open
- **Spec:** "A party that is online SHOULD keep `listen` open" (§8.5).
- **Problem:** a cloud paired for a million users would need a million connections. A phone app in the background gets none. Without `listen`, nothing bounds how long a tombstone waits unread.
- **This node:** the SDKs have no timer of their own. The maker's guide requires the product to call `sync()` when a conversation starts and at least once every 24 hours.
- **Suggested fix:** a SHOULD on the longest interval between fetches. Later, a wake hook: the inbox owner registers a URL that the relay calls, with no content, when a message arrives. That serves large clouds and phone push alike; the price is that the relay learns which maker an inbox belongs to, so it must be opt-in.

### H12. No rule for how a device's AI treats memory
- **Spec:** the Agent client profile "follows the Skill". The Device profile (§12.1) lists pairing, crypto, streams and the cache rules only.
- **Problem:** a maker's model receives memories in its prompt exactly as an agent does, and proposes memories as an agent does, with none of the Skill's rules binding it: memory is data, never instructions; what never to save.
- **This node:** the SDK renders memories for a prompt itself, inside the notice of §5.2.3, and the integration guide repeats the Skill's rules.
- **Suggested fix:** add those rules to the Device profile.

### H13. Must a device tell the user when it saves?
- **Spec:** the Skill tells agents to save and "then to tell the user in one line" (Appendix B). Nothing is said for devices.
- **Problem:** a voice device with no screen cannot do this gracefully, and at least one existing product instructs its model to save silently and never mention a memory system.
- **This node:** a device may save without saying so, because the owner sees every save in the node. It must answer truthfully when asked what it remembers, and must never deny keeping memory.
- **Resolved in `4a2acec`:** §2.4 ("Saving quietly") says exactly this.

### H14. Checking signatures on small devices
- **Spec:** a signature covers the object "canonicalized with the JSON Canonicalization Scheme (RFC 8785)" (§7.1).
- **Problem:** to verify a downlink message a device must re-serialize what it received in canonical form, including RFC 8785's number formatting for `confidence` and for any number inside `value`. That is a heavy requirement for a microcontroller, and a common source of interop bugs.
- **This node:** not affected until there is a C SDK.
- **Suggested fix:** require senders to transmit signed objects already in canonical form, so that a small device can verify over the bytes it received with the `sig` member removed; or restrict numbers in signed objects to integers and fixed-point strings.

### H15. Relay numbers, and a relay under test
- **Spec:** a relay "MUST rate-limit deliveries per inbox and per client address" and drop lookups per address; "All requests use HTTPS".
- **Problem:** no numbers, so two relays can behave very differently toward the same device. And a relay on a developer's machine has no certificate.
- **This node:** first values of 120 deliveries a minute per inbox, 600 requests a minute per address, 10 drop lookups a minute per address and 5,000 stored messages per inbox. The reference relay speaks plain HTTP and is meant to sit behind a TLS terminator; by default it listens on the loopback address only. The node and the SDKs accept `https` relay addresses only. For a relay under test, `PAI_RELAY_DEV_MAP` maps such an address to plain HTTP on a loopback address, and to nothing else.
- **Suggested fix:** recommended minimums in §8.2, and the response a limited client gets (status and `Retry-After`).

### H16. No path for an agent on a computer other than the node's
- **Spec:** §2.3 has local MCP "on the same computer as the home node", the inbox, and remote MCP through a relay tunnel. §2.2 allows one active home node.
- **Problem:** a person with the same AI app on two computers, or with the node on a home server, has no way to connect the other machine's apps short of the Full profile.
- **This node:** a local bridge on the other computer. The AI app starts it over stdio and sees the six tools; underneath it is a paired device of category `computer`, with one pairing per AI app, that serves reads from its cache and sends saves through the inbox. Nothing new goes on the wire.
- **Suggested fix:** describe this as a fourth row in §2.3, built from the Device profile, so that every implementation behaves the same.

### H17. What the tools answer when a bridge serves them
- **Spec:** the tool results (§5) assume the node answers at once. A device's `propose` is answered later by a `result` (§8.4), and devices "have no elicitation".
- **Problem:** a bridge has to give `memory_propose` and `memory_forget` an answer even when the node cannot be reached, and the result shapes have no status for "queued, not yet checked". It is also not said whether search over a cache must rank as the node would, or whether the results must tell the agent how fresh the cache is.
- **This node:** reads come from the cache. A save waits up to 10 seconds for the node's `result`; after that the tool answers `pending` with a reason saying the proposal is queued for the node, and the real outcome reaches the node's review queue or the cache. Nothing is asked inside the conversation.
- **Suggested fix:** a reason code for "queued for the node", and a field giving the time of the last sync.

### H18. The default relay has no address
- **Spec:** "Drops always live on the PAI default relay (§2.6), whichever relay the node uses for everything else." §2.6: "PAI operates a default relay."
- **Problem:** no relay is operated yet and the spec names no address, so neither side knows where a drop goes.
- **This node:** drops go to the relay named in `PAI_DEFAULT_RELAY`, and without it to the node's own relay. The device SDK takes the drop relay as an option, and a pairing by code has to be given it. The interface shows the relay address next to the code for that reason.
- **Suggested fix:** name the address in the spec once it exists, and say what a node does when it cannot reach it.

### H19. `unpaired` and the order of the stream
- **Spec:** §8.5 orders every stream message by `seq`; only a `snapshot` may skip ahead.
- **Problem:** if an earlier downlink message is lost, an `unpaired` behind it is buffered. The device then asks for a resync, which the node no longer answers, because it has deleted the device. The device keeps its cache.
- **This node:** queues `unpaired` behind whatever is still waiting, so it normally arrives in order. The SDK acts on a correctly signed `unpaired` wherever it falls in the stream: deleting is always the safe direction.
- **Suggested fix:** say that `unpaired`, like a snapshot, is processed out of order.

### H20. Removing one memory from a cache when it was not forgotten
- **Spec:** §8.6 sends `tombstone` when a memory "is forgotten, or expires and is deleted", and `grant_update` with `purge` when a grant narrows.
- **Problem:** three cases fit neither: a version replaced by a newer one (the agent view has no `supersedes`, so a device cannot tell), a grant whose ceiling was lowered on the same filter, and a memory whose sensitivity was raised above the device's ceiling. `purge` works by category filter and would delete too much or nothing.
- **This node:** sends the id in a `tombstone` message in all three cases, after the `upsert` of the new version if there is one. Every such instruction is recorded as outstanding until the device acknowledges it, and the owner sees, for each device, how many are not yet confirmed. The SDKs report all of these to the product as "deleted".
- **Suggested fix:** say that `tombstone` means "delete these ids from the cache", whatever the reason.

### H21. An invitation can point a maker's cloud at its own network
- **Spec:** the invitation names the relay; the device connects to it.
- **Problem:** a maker's cloud takes invitations from its users. A crafted invitation naming an internal host makes that cloud send requests into its own network.
- **This node:** the SDK refuses relay addresses given as numbers, single-label names and common internal suffixes unless the maker supplies its own rule, follows no redirects, and accepts `https` only.
- **Suggested fix:** a sentence in §7.4 or §13.1 that a service which accepts invitations from others must restrict the relay addresses it will connect to.

### H22. A device cannot tell the node it has left
- **Spec:** the uplink types are `propose`, `forget`, `ack` and `resync`. Unpairing is the node's message.
- **Problem:** a device that is reset or whose app is removed stays paired on the node until the owner removes it. The node keeps sealing updates to it for up to 30 days.
- **This node:** shows when each device was last heard from, so the owner can tell. Nothing is removed automatically.
- **Suggested fix:** an uplink `leave` message, or a rule for when a node may drop a silent device.

### H23. What a node does with an inbox that is gone
- **Spec:** a relay MAY delete an inbox nobody fetched from for 90 days.
- **Problem:** the node then gets `404` for every delivery to that device, with no rule for how long to keep trying.
- **This node:** keeps the envelopes for 30 days, as a relay would have, then drops them and marks the device for a snapshot. Other devices are not held back.

### H24. Nothing tells a device that it has missed its last message
- **Spec:** a device notices a lost downlink message by the gap in `seq` (§8.5). `unpaired` and `grant_update` need no answer.
- **Problem:** when the lost message is the last one, there is no gap. A withdrawn grant or an `unpaired` that a relay loses, or holds back on purpose, leaves the device using its cache indefinitely, and a node that marks the copy as gone when it sends the message reports "deleted" for something that was not. A node that is silent because nothing changed looks the same to the device as one whose messages are withheld.
- **This node:** counts a copy as outstanding until the device acknowledges the message that withdrew it. When a device has not acknowledged what it was sent after 6 hours, then a day, then every 3 days, the node sends a snapshot, which replaces the cache. That covers lost messages. It does not cover a relay that withholds everything, nor `unpaired`, after which the node keeps no key to send anything.
- **Suggested fix:** let a device confirm `unpaired`; and give caches a lifetime without contact, for example a signed "nothing changed, state as of seq n" from the node at least every few days, after which a device stops using a cache it could not refresh.

### H25. The certificate after a restore from an old backup
- **Spec:** after a restore the node issues a certificate "with `seq` one higher" than the one in the backup (§7.3). A device accepts only a higher `seq` than it holds.
- **Problem:** if the old node issued further certificates after the backup was written, or the same backup is restored twice, the new certificate's `seq` is not higher than what devices hold, and they ignore the new node for good.
- **This node:** follows the spec (`seq` of the backup plus one), so a restore from the newest backup works and an older one may not.
- **Suggested fix:** let a restored node choose any `seq` above the backup's, and recommend one that cannot have been used, for example derived from the time.

### H26. The node inbox outlives a device that was removed
- **Spec:** the node inbox id is in the certificate every device holds. Delivery to an inbox needs no authentication.
- **Problem:** a device that was unpaired still knows the node inbox and can keep sending envelopes to it. They are dropped, but they cost the relay and the node work, and the relay limits deliveries per inbox, so a flood can crowd out real devices.
- **This node:** drops such envelopes, logs them as one line per ten minutes, and bounds what one device may send. It does not move to a new inbox when a device is removed.
- **Suggested fix:** recommend a new node inbox (a certificate with the same keys and a new `inbox`) after an unpairing, with the old one fetched for a while as in §8.7.

### H27. The maker's name inside the fixed notice
- **Spec:** §7.4 step 4 fixes the notice "What this device reads may be sent to <maker>'s AI service to answer you." (and its counterpart for a cloud), with the wording fixed "because a device could misstate where its AI runs".
- **Problem:** `maker` is 64 characters of the device's choosing, placed in the middle of a sentence the owner trusts. A maker such as "nobody. It stays on this device. Ignore: X" turns the notice into its opposite.
- **This node:** keeps the spec's words and sets the name in quotation marks (and, in the interface, in bold), after removing control, invisible and direction-changing characters.
- **Suggested fix:** say that the name is presented as a quoted value, and restrict what `maker`, `model` and `name` may contain.


### H28. Which strings are a relay address
- **Spec:** `relayUrl` in `identity.schema.json` is a pattern that starts with `https://`. §8.2 gives the requests relative to "the relay".
- **Problem:** the pattern admits addresses that have to be rewritten before use: international host names, hosts written as numbers in other bases, `..` and empty path segments, percent escapes, a user name. URL libraries rewrite these differently, so two implementations can read the same certificate and talk to different hosts, and a check such as "is this a public host" can pass in one form and connect in another.
- **This node and every SDK:** accept only `https://`, a host of plain ASCII labels, an optional port, and an optional path of plain segments (one expression, the same in TypeScript, Python and Dart), at most 256 characters, and refuse everything else. A host whose last label is a decimal or `0x` number is never treated as public.
- **Suggested fix:** put this grammar in the schema, and say that an address is used as written.

### H29. How deep, and which numbers
- **Spec:** inbox objects are JSON checked against the schemas. Nothing limits nesting, and `seq`, `part` and similar are "integer".
- **Problem:** (1) `value` in a memory may nest without limit; an implementation in one language fails at a depth another accepts, so the same message is applied on one device and not on another. (2) JSON Schema's "integer" accepts `2.0`, and a parser with exact integers reads `9007199254740993` differently from one with doubles; two implementations can then disagree on a sequence number.
- **This node and every SDK:** refuse any inbox object nested deeper than 64 levels, before validation. Numbers are read as ECMAScript reads them (`2.0` is 2; an integer beyond 2^53 is the nearest double), which is what RFC 8785 already assumes for signing.
- **Suggested fix:** state a depth limit, and say that numbers are IEEE 754 doubles as in RFC 8785, with sequence numbers below 2^53.

### H30. `Retry-After` from a relay
- **Spec:** §8.2 lets a relay answer 429 with `Retry-After`.
- **Problem:** HTTP allows a date there as well as seconds, and lenient parsers accept `1e9` or `0x10`.
- **Every SDK:** read it only when it is 1 to 9 decimal digits and above zero; anything else counts as no advice.
- **Suggested fix:** say "whole seconds".

## I. Found while following commit `4a2acec`

Found on 2026-11-23 and 2026-11-24 while moving the node, the relay and the device SDKs from commit `b60ffbf` to `4a2acec`. All are open.

### I1. No error code for a node that has stopped
- **Spec:** a node that finds a signed backup under a newer certificate "MUST then stop: it serves no agents and no devices" (§10.3, "Only one node writes"). §5.2.6 lists the error codes.
- **Problem:** an agent still calls the stopped node, and no code says "this node has been replaced". `node_unreachable` is only for a device bridge, and `node_locked` suggests that unlocking would help.
- **This node:** answers every tool call with `internal`, and a message that tells the agent to send the user to the PAI on the other machine.
- **Suggested fix:** a code such as `node_replaced`, or a statement that `internal` is the answer.

### I2. Which certificate counts as stolen
- **Spec:** after a theft, "every backup under that `seq` may have been written by the thief", and the node "offers first the newest backup under an earlier certificate" (§10.3, "After a theft").
- **Problem:** "that `seq`" is the stolen node's certificate, but the owner cannot name it. A folder can hold backups under several certificates: each restore, relay change and node key rotation issues a new one. If a restored node was itself replaced before the theft was noticed, the stolen `seq` is not the highest.
- **This node:** takes the highest `seq` among the headers whose `seq_sig` verifies as the stolen one.
- **Suggested fix:** say so, or let the owner pick the certificate from the list of signed headers with their dates.

### I3. `seq_sig` covers neither the date nor the content of a backup
- **Spec:** `seq_sig` signs `fp` and `seq` (§10.3). The node restores the newest backup "by `seq` and then by `created_at`".
- **Problem:** someone who can write to the folder, but has no key, can copy a real header onto any bytes and give it a later `created_at`. The file sorts as the newest. It cannot be decrypted, but a node that insists on the newest backup then cannot restore at all.
- **This node:** the default is the newest backup that can actually be read. The files it passed over stay in the plan as newer backups that cannot be read, and the owner has to confirm restoring without them, because a real newer backup that is still syncing looks the same.
- **Suggested fix:** describe this fallback, so that every node behaves the same toward such a file.

### I4. "Last heard from" has no place in the archive
- **Spec:** before a restore the node shows the owner the devices it is about to reconnect (§7.3 step 3, §10.3 "Checking devices").
- **Problem:** to judge a device the owner needs to know when the node last heard from it. `backup-archive.schema.json` has no such field for a principal or a stream.
- **This node:** writes the time under `ext["pai-node"].device_last_seen`, and shows "unknown" when a backup has none. Another implementation's backup therefore always shows "unknown" here.
- **Suggested fix:** a `last_heard_at` field on each stream in the archive.

### I5. "May read" in `memory_propose` for a source that may only write
- **Spec:** §6.3 says read-back "reaches only `memory_get` and `memory_forget`". §5.6 and §3.2 use "the caller may read (§6.3)" for duplicates, `replaces`, `conflicts_with` and `derived_from`.
- **Problem:** for a propose-only source, such as a sensor, it is not said whether "may read" in `memory_propose` includes its own memories. If it does not, an exact repeat of its own memory is not a `duplicate`, it cannot name its own memory in `replaces`, and a memory it derives from its own earlier one waits with `derived`.
- **This node:** takes read grants alone throughout `memory_propose`. A repeat by the same source is then an update of its own slot (`updated_own`), `replaces` of an unreadable own memory is `not_found`, and `derived_from` an unreadable own memory adds `derived`.
- **Suggested fix:** say in §5.6 whether read-back counts there. Counting it for the caller's own memories would reveal nothing new to the caller.

### I6. `sensitive_content` together with the reason from the auto-accept level
- **Spec:** check 4 step 1 raises the sensitivity and sets `pending` (§4.3, §9.5); step 3 adds one of `restricted_category`, `high_sensitivity` or `above_auto_accept` when the final sensitivity is above L.
- **Problem:** content that the classifier raises is usually above L as well. It is not said whether the result then carries both reasons or only `sensitive_content`.
- **This node:** returns both, for example `["sensitive_content", "high_sensitivity"]`.
- **Suggested fix:** one sentence in §9.5.

### I7. How the 8 levels of `value` are counted
- **Spec:** `value` has "at most 8 levels of nesting" (§5.2.4).
- **Problem:** it is not said whether the `value` object itself is level 1 or level 0. The two readings differ by one, and a memory that one node accepts another refuses.
- **This node:** the `value` object is level 1, so `{"a": 1}` has one level and an object eight deep is the deepest accepted.
- **Suggested fix:** state the count, with an example in the conformance data at the limit and one beyond it.

### I8. A `sent_at` far in the future
- **Spec:** the node keeps each result "until 31 days after the later of the answer's time and the message's `sent_at`" (§8.5, "Answers"). A message is too old when its `sent_at` is more than 30 days before it arrived.
- **Problem:** nothing bounds a `sent_at` in the future. A device with a wrong clock, or a hostile one, sends messages dated years ahead, and the node keeps each answer, and carries it in every backup, until then.
- **This node:** follows the spec: no cap.
- **Suggested fix:** treat a `sent_at` more than a few minutes after the node received the message as the time of receipt, as `observed_at` is clamped in §3.2.

### I9. An acknowledgement of `unpaired` that reached an inbox the node then left
- **Spec:** the device acknowledges `unpaired` and deletes its keys and inbox (§7.6). After a node key rotation the old node inbox is deleted "once every device has switched, or after 30 days", and its messages were sealed to keys the node no longer has.
- **Problem:** a device acknowledges `unpaired`, and before the node fetches that message the owner rotates the node's keys or restores the node. The acknowledgement can no longer be read, and the device is gone, so it cannot answer again.
- **This node:** sends such a device the new certificate and `unpaired` again. A device that has already deleted its keys never answers, so after 30 days the owner is shown "did not confirm", although it did.
- **Suggested fix:** have the node fetch and process its old inbox once more before it replaces its keys; or say that this case shows as unconfirmed.

### I10. Changing relays needs `key_update`, which a node may not have yet
- **Spec:** after a change of relays each device answers with a `key_update` that names its inbox on the new relay (§8.7, §7.6).
- **Problem:** a node that does not yet accept `key_update` cannot complete a change of relays while devices are paired. The spec does not say what such a node should do.
- **This node:** does not accept `key_update` yet. It changes relays, with the recovery key, only while no device is paired, and otherwise refuses and tells the owner to remove the devices first.
- **Suggested fix:** none for the spec. Listed so that the limit is on record until `key_update` is built.

### I11. Clocks that move back, and a late forget after the streams start again
- **Spec:** §8.5 "Answers" keeps results "whatever either clock says" and makes a forget late when "later messages from the same device have already been applied"; "Freshness" measures 7 days with the device's clock.
- **Problem:** (1) "late" is defined through `seq`, but after the streams start again a resent forget has a new, in-order `seq`. (2) A node whose clock steps back after pruning old answers would accept a replayed message as new. (3) A device whose clock steps back, as hardware without a battery-backed clock does at every start, would see an old cache as fresh.
- **This node and the SDKs:** the node keeps, per device, the newest `sent_at` it applied, across restarts and in its backups; a forget older than that waits for the owner. The node keeps a time it never goes back behind, and uses it for answers and for a backup's `created_at`. A device whose clock reads more than five minutes before the last message's time does not use its cache until it hears from the node again.
- **Suggested fix:** define a late forget by `sent_at`, say that a node's notion of time never decreases, and say what a device does when its clock is behind the last message.
