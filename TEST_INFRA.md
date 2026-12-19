# Instagram Business & Family Chat Management System: E2E Test Infrastructure Specification (TEST_INFRA.md)

**Document Version**: 1.0.0  
**Target Environment**: Linux x86_64, 11th Gen Intel Core i3-1125G4 (Tiger Lake AVX2/AVX-512)  
**Security & Compilation Mandate**: Pure C11 Hardened Systems Architecture (`-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=3 -fPIE -pie`)  
**Scope**: Track B Independent Opaque-Box End-to-End Testing Track for Instagram Business Management, Knowledge Extraction, Book Pipeline, AI Content Generation, Family Chat, RBAC, and Human-in-the-Loop Publishing Gate  

---

## 1. Executive Summary & Dual Track Architecture

This specification defines the testing philosophy, formal verification methodology, 4-tier architectural taxonomy, feature inventory mapping, execution interfaces, and pass/fail criteria for the **Instagram Business & Family Chat Management System** (`/home/randombro/teamwork_projects/instagram_manager`).

In accordance with `/home/randombro/GEMINI.md` and the team dispatch protocol, engineering is decoupled into two independent tracks:
- **Track A (Implementation Track)**: Implements M1 (Foundations & Storage), M2 (Instagram Business Messaging & Knowledge Extractor), M3 (Book Pipeline & Google Play Books), M4 (AI Post & Story Generation), M5 (Family Chat Server, RBAC & Publishing Approval Gate), and M6 (System Integration & Verification).
- **Track B (E2E Testing Track)**: Operates with complete structural and logical independence to design, author, build, and execute a comprehensive opaque-box test suite across Tiers 1 through 4, culminating in the publication of `TEST_READY.md`.

```
===================================================================================================
                       INSTAGRAM BUSINESS & FAMILY CHAT MANAGEMENT SYSTEM
                       /home/randombro/teamwork_projects/instagram_manager/
===================================================================================================
                                      │                               │
                                      ▼                               ▼
                     [Track A: Implementation Track]     [Track B: E2E Testing Track]
                     ├── M1: Foundations & Storage       ├── Tier 1: Feature Coverage (Isolation)
                     ├── M2: Instagram Messaging & KB    ├── Tier 2: Boundary & Corner Cases
                     ├── M3: Book Ingestion & Google     ├── Tier 3: Cross-Feature Interactions
                     ├── M4: AI Generation & Formatting  ├── Tier 4: Real-World Scenarios
                     ├── M5: Family Chat, RBAC, Gate     ├── E2E Runner (bin/e2e_test_runner)
                     └── M6: Integration & Polish        └── Publishes TEST_READY.md
===================================================================================================
```

---

## 2. Opaque-Box, Requirement-Driven Testing Philosophy

The Track B E2E test suite strictly enforces the following principles:

1. **Opaque-Box Contract Invariance**:
   Tests interact exclusively with observable external contracts:
   - HTTP/1.1 REST endpoints (e.g. `/api/webhook/instagram`, `/api/auth/login`, `/api/chat/messages`, `/api/admin/drafts/:id/approve`).
   - Server-Sent Events (SSE) streams (`/api/chat/stream`).
   - Wire headers (`X-Hub-Signature-256`, `Authorization: Bearer <token>`, `Content-Type`).
   - Embedded mock server wire traffic (simulating Meta Graph API, Gutendex/Gutenberg, Google Cloud Books API, AI endpoints).
   - Observable SQLite persistent state (`knowledge_items`, `drafts`, `tasks`, `users`, `sessions`, `messages`, `audit_log`).
   - Power-safe filesystem artifacts (`data/books/`, `data/media/`).
   No test inspects private static variables or internal function call stacks.

2. **Deterministic Output Derivation**:
   Every assertion is derived from authoritative specifications:
   - Requirements R1–R5 and Acceptance Criteria in `ORIGINAL_REQUEST.md`.
   - Meta Graph API v21.0 Webhook and Send API specifications.
   - RFC 7523 (JSON Web Token Profile for OAuth 2.0 Client Authentication) and RFC 7515 (JWS / RS256).
   - EPUB 3.2 format specifications (magic byte sequence `PK\x03\x04` and `mimetype`).
   - POSIX / ext4 directory persistence invariants (`fsync` and atomic rename).

3. **Zero-Placeholder Guarantee**:
   In strict compliance with `/home/randombro/GEMINI.md`, all tests, mock fixtures, and assertion routines are genuine, compilable pure C code. Zero stubs, zero `// TODO`, and zero tautological assertions (`assert(1 == 1)`) are permitted.

4. **Self-Contained Isolation**:
   Every test case sets up its own state, utilizes isolated transaction contexts or unique test IDs, executes independently of test ordering, and cleans up temporary filesystem and database artifacts upon completion.

---

## 3. Four-Tier Test Architecture & Feature Inventory Mapping

The test suite is structured into four distinct, progressive tiers covering all 36 inventoried features across requirements R1–R5:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                               FOUR-TIER TEST ARCHITECTURE                              │
├───────────────────────────────┬───────────────────────────────┬────────────────────────┤
│ Tier 1: Feature Coverage      │ Tier 2: Boundary & Corner     │ Tier 3: Combinatorial  │
│   Isolation testing of each   │   Stress limits, timeouts,    │   Pairwise feature     │
│   functional capability across│   signature failures, 24h     │   interactions, full   │
│   R1–R5 (>=5 tests / feature) │   window, crash recovery.     │   pipelines & fallbacks│
├───────────────────────────────┴───────────────────────────────┴────────────────────────┤
│ Tier 4: Real-World Scenarios                                                           │
│   Multi-user family chat channels, concurrent DMs, owner task delegation,              │
│   simultaneous post/story reviews, and daily lifecycle simulations.                    │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### 3.1 Feature Inventory Mapping Table (36 Features Across R1–R5)

| # | Req | Feature Name | Tier 1 Coverage | Tier 2 Boundary | Tier 3 Pairwise | Tier 4 Scenario |
|---|---|---|---|---|---|---|
| 1 | R1 | Instagram Webhook Ingress (GET Challenge) | `T1_IG_01` | `T2_WEBHOOK_01` | `T3_COMB_01` | `T4_SCEN_06` |
| 2 | R1 | Webhook Signature Verification (HMAC-SHA256) | `T1_IG_02` | `T2_WEBHOOK_02` | `T3_COMB_01` | `T4_SCEN_06` |
| 3 | R1 | Contextual Auto-Reply FSM | `T1_IG_03` | `T2_RATE_01` | `T3_COMB_02` | `T4_SCEN_06` |
| 4 | R1 | 24-Hour Policy Window Enforcement | `T1_IG_04` | `T2_RATE_02` | `T3_COMB_02` | `T4_SCEN_06` |
| 5 | R1 | Webhook Deduplication & Echo Suppression | `T1_IG_05` | `T2_WEBHOOK_03` | `T3_COMB_01` | `T4_SCEN_06` |
| 6 | R1 | Movie Knowledge Extraction | `T1_KB_01` | `T2_KB_01` | `T3_COMB_02` | `T4_SCEN_06` |
| 7 | R1 | Recipe Knowledge Extraction | `T1_KB_02` | `T2_KB_02` | `T3_COMB_04` | `T4_SCEN_06` |
| 8 | R1 | Quote Knowledge Extraction | `T1_KB_03` | `T2_KB_03` | `T3_COMB_03` | `T4_SCEN_06` |
| 9 | R1 | Book Recommendation Extraction | `T1_KB_04` | `T2_KB_04` | `T3_COMB_01` | `T4_SCEN_06` |
| 10 | R1 | SQLite Knowledge Base WAL Persistence | `T1_KB_05` | `T2_CRASH_01` | `T3_COMB_01` | `T4_SCEN_06` |
| 11 | R2 | Gutenberg / Gutendex Catalog Crawler | `T1_BOOK_01` | `T2_BOOK_01` | `T3_COMB_01` | `T4_SCEN_06` |
| 12 | R2 | Standard Ebooks & Archive Fallbacks | `T1_BOOK_02` | `T2_BOOK_02` | `T3_COMB_01` | `T4_SCEN_06` |
| 13 | R2 | EPUB/PDF HTTP Streaming Downloader | `T1_BOOK_03` | `T2_BOOK_03` | `T3_COMB_01` | `T4_SCEN_06` |
| 14 | R2 | EPUB Magic Bytes (`PK\x03\x04`) Validation | `T1_BOOK_04` | `T2_BOOK_04` | `T3_COMB_01` | `T4_SCEN_06` |
| 15 | R2 | PDF Header (`%PDF-`) Validation | `T1_BOOK_05` | `T2_BOOK_05` | `T3_COMB_01` | `T4_SCEN_06` |
| 16 | R2 | Corrupt / Truncated Download Cleanup | `T1_BOOK_06` | `T2_BOOK_06` | `T3_COMB_01` | `T4_SCEN_06` |
| 17 | R2 | RFC 7523 RS256 JWT Generator | `T1_GPB_01` | `T2_GPB_01` | `T3_COMB_06` | `T4_SCEN_06` |
| 18 | R2 | Google OAuth2 Token Exchange & Cache | `T1_GPB_02` | `T2_GPB_02` | `T3_COMB_06` | `T4_SCEN_06` |
| 19 | R2 | Google Play Books Multipart Uploader | `T1_GPB_03` | `T2_GPB_03` | `T3_COMB_01` | `T4_SCEN_06` |
| 20 | R2 | Book Ingestion Chat Assistant Alert | `T1_GPB_04` | `T2_GPB_04` | `T3_COMB_01` | `T4_SCEN_06` |
| 21 | R3 | AI Concept Prompt Formulation Engine | `T1_AI_01` | `T2_AI_01` | `T3_COMB_03` | `T4_SCEN_04` |
| 22 | R3 | AI JSON Response Schema Parser | `T1_AI_02` | `T2_AI_02` | `T3_COMB_03` | `T4_SCEN_04` |
| 23 | R3 | Feed Post Formatter (1:1 / 4:5 Ratios) | `T1_AI_03` | `T2_AI_03` | `T3_COMB_03` | `T4_SCEN_05` |
| 24 | R3 | Story Formatter (9:16 Ratio & Safe Margins) | `T1_AI_04` | `T2_AI_04` | `T3_COMB_04` | `T4_SCEN_05` |
| 25 | R3 | Pure C Offline Media Synthesizer | `T1_AI_05` | `T2_AI_05` | `T3_COMB_03` | `T4_SCEN_05` |
| 26 | R3 | Atomic Media Storage & SHA-256 Hashing | `T1_AI_06` | `T2_CRASH_02` | `T3_COMB_03` | `T4_SCEN_05` |
| 27 | R4 | Pure C HTTP/1.1 Non-Blocking Server | `T1_CHAT_01` | `T2_CHAT_01` | `T3_COMB_08` | `T4_SCEN_01` |
| 28 | R4 | Responsive Single-Page App Delivery | `T1_CHAT_02` | `T2_CHAT_02` | `T3_COMB_08` | `T4_SCEN_01` |
| 29 | R4 | Salted SHA-256 / PBKDF2 Auth & Register | `T1_CHAT_03` | `T2_AUTH_01` | `T3_COMB_05` | `T4_SCEN_01` |
| 30 | R4 | Cryptographic Session Minting & Revocation | `T1_CHAT_04` | `T2_AUTH_02` | `T3_COMB_05` | `T4_SCEN_01` |
| 31 | R4 | Multi-User Shared Family Channels | `T1_CHAT_05` | `T2_CHAT_03` | `T3_COMB_08` | `T4_SCEN_01` |
| 32 | R4 | Private 1-on-1 Direct Messaging | `T1_CHAT_06` | `T2_CHAT_04` | `T3_COMB_09` | `T4_SCEN_02` |
| 33 | R4 | Server-Sent Events (SSE) Push Stream | `T1_CHAT_07` | `T2_CHAT_05` | `T3_COMB_08` | `T4_SCEN_03` |
| 34 | R4 | RBAC Engine (`ROLE_OWNER` vs `ROLE_FAMILY`)| `T1_RBAC_01` | `T2_RBAC_01` | `T3_COMB_05` | `T4_SCEN_01` |
| 35 | R4 | Slash Command Interceptor & 403 Guard | `T1_RBAC_02` | `T2_RBAC_02` | `T3_COMB_05` | `T4_SCEN_01` |
| 36 | R4 | Owner Asynchronous Task Engine | `T1_RBAC_03` | `T2_TASK_01` | `T3_COMB_03` | `T4_SCEN_04` |
| - | R5 | Draft Lifecycle FSM State Machine | `T1_GATE_01` | `T2_GATE_01` | `T3_COMB_03` | `T4_SCEN_05` |
| - | R5 | Strict Never-Auto-Publish Invariant | `T1_GATE_02` | `T2_GATE_02` | `T3_COMB_03` | `T4_SCEN_05` |
| - | R5 | Owner Draft Preview Delivery | `T1_GATE_03` | `T2_GATE_03` | `T3_COMB_03` | `T4_SCEN_05` |
| - | R5 | Owner Explicit Approval Action | `T1_GATE_04` | `T2_GATE_04` | `T3_COMB_03` | `T4_SCEN_05` |
| - | R5 | Owner Explicit Rejection Action | `T1_GATE_05` | `T2_GATE_05` | `T3_COMB_04` | `T4_SCEN_05` |
| - | R5 | Instagram Graph API Media Publishing Flow | `T1_GATE_06` | `T2_GATE_06` | `T3_COMB_03` | `T4_SCEN_05` |
| - | R5 | Concurrency & Double-Click Idempotency | `T1_GATE_07` | `T2_CRASH_03` | `T3_COMB_03` | `T4_SCEN_05` |
| - | R5 | Power-Loss Crash Recovery Guard | `T1_GATE_08` | `T2_CRASH_04` | `T3_COMB_07` | `T4_SCEN_06` |

---

## 4. Directory Layout & Compilation Scheme

The E2E test harness resides entirely within `tests/e2e/` and compiles to a native standalone binary at `bin/e2e_test_runner`:

```
/home/randombro/teamwork_projects/instagram_manager/
├── tests/
│   ├── mock_external_apis.h          # Shared mock external API contracts
│   ├── mock_external_apis.c          # Mock Meta, Gutendex, Google, AI server
│   └── e2e/
│       ├── e2e_test_harness.h        # Assertions, HTTP clients, crypto, runner core
│       ├── e2e_test_harness.c        # Harness implementation & embedded mock server
│       ├── test_tier1_features.c     # Tier 1: Feature coverage (R1-R5)
│       ├── test_tier2_boundaries.c   # Tier 2: Boundary & corner cases
│       ├── test_tier3_combinations.c # Tier 3: Pairwise cross-feature interactions
│       ├── test_tier4_scenarios.c    # Tier 4: Real-world multi-user scenarios
│       └── e2e_runner.c              # Main CLI entry point
├── bin/
│   └── e2e_test_runner               # Compiled hardened E2E test runner binary
├── TEST_INFRA.md                     # This specification
├── TEST_READY.md                     # Verification report and run log
└── test_results.json                 # Machine-readable test report output
```

### 4.1 Native Compilation Command

The test runner is compiled using native GCC with Tiger Lake defense-in-depth flags:

```bash
gcc -std=c11 -Wall -Wextra -Werror -O2 \
    -D_FORTIFY_SOURCE=3 -fstack-protector-strong -ftrivial-auto-var-init=zero \
    -fstack-clash-protection -fPIE -pie -Wl,-z,relro,-z,now \
    -Iinclude -Itests -Itests/e2e \
    tests/e2e/e2e_test_harness.c \
    tests/e2e/test_tier1_features.c \
    tests/e2e/test_tier2_boundaries.c \
    tests/e2e/test_tier3_combinations.c \
    tests/e2e/test_tier4_scenarios.c \
    tests/e2e/e2e_runner.c \
    -lcurl -lssl -lcrypto -lsqlite3 -lpthread \
    -o bin/e2e_test_runner
```

---

## 5. Command-Line Interface & Invocation Modes

The test runner provides a standardized CLI interface:

```bash
# Run all E2E test tiers with colored terminal output:
./bin/e2e_test_runner --all

# Run individual tiers:
./bin/e2e_test_runner --tier 1
./bin/e2e_test_runner --tier 2
./bin/e2e_test_runner --tier 3
./bin/e2e_test_runner --tier 4

# Run all tiers and output structured JSON report:
./bin/e2e_test_runner --all --json test_results.json

# Display help and options:
./bin/e2e_test_runner --help
```

---

## 6. Pass / Fail Criteria & Statutory Quality Gates

The E2E test suite defines rigorous, non-negotiable quality gates:

1. **Zero-Defect Pass Rate**:
   - 100% of executed test cases across all selected tiers must pass.
   - Any single assertion failure, unhandled HTTP status, or unexpected state transition constitutes an immediate suite failure (exit code `1`).

2. **Zero Memory Leaks & Undefined Behavior**:
   - Must pass cleanly under AddressSanitizer and UndefinedBehaviorSanitizer:
     `-fsanitize=address,undefined -fno-omit-frame-pointer`.
   - Zero heap memory leaks and zero buffer overruns.

3. **Compiler Cleanliness**:
   - Zero compiler warnings under `-Wall -Wextra -Werror -std=c11`.

4. **Security & RBAC Enforcement**:
   - Non-owner users must receive HTTP 403 / Access Denied on every administrative endpoint and slash command without exception.
   - No draft in `PENDING_APPROVAL` or `REJECTED` state may trigger an Instagram publish request.

5. **Crash-Resilience Verification**:
   - Power-loss simulation during active drafts or transactions must recover cleanly using SQLite WAL mode without database corruption or orphan publication.
