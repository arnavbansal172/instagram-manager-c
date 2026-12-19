# Master Project Specification: Instagram Business Account Manager & Custom Family Chat System

## 1. System Architecture Overview

The system is a production-grade, hardened Pure C (C99/C11) application engineered to operate 24/7 on Linux x86_64 host hardware (Intel Core i3-1125G4, 8 GB RAM, direct AC mains power with no battery). It integrates external social messaging, public domain literature ingestion, automated AI content generation, and a custom family chat web application with an unyielding human-in-the-loop owner publishing approval gate.

```
+-----------------------------------------------------------------------------------------------------+
|                                          SYSTEM TOPOLOGY                                            |
|                                                                                                     |
|  +------------------------+      +---------------------------+      +----------------------------+  |
|  | Instagram Business API |      | Public Domain Repositories|      | Google Cloud / Play Books  |  |
|  | - Webhooks (DM ingress)|      | - Project Gutenberg       |      | - RFC 7523 RS256 JWT       |  |
|  | - Graph API v21.0 Send |      | - Standard Ebooks         |      | - OAuth2 Bearer Token      |  |
|  | - Container Publishing |      | - Internet Archive        |      | - Resumable/Multipart API |  |
|  +------------------------+      +---------------------------+      +----------------------------+  |
|              ▲                                 ▲                                   ▲                |
|              │ (HTTPS / TLS 1.3)               │ (HTTP/HTTPS)                      │ (HTTPS)        |
|              ▼                                 ▼                                   ▼                |
|  +-----------------------------------------------------------------------------------------------+  |
|  |                                  PURE C APPLICATION DAEMON                                    |  |
|  |                                                                                               |  |
|  |   +-----------------------+     +--------------------------+     +------------------------+   |  |
|  |   | Instagram DM & Parser |     | Knowledge Extractor      |     | Book Pipeline Engine   |   |  |
|  |   | - HMAC-SHA256 verify  |     | - Movie, Recipe, Quote   |     | - EPUB/PDF Downloader  |   |  |
|  |   | - Auto-reply FSM      |     | - Book Recommendations   |     | - Google Books Upload  |   |  |
|  |   +-----------------------+     +--------------------------+     +------------------------+   |  |
|  |               │                              │                                │               |  |
|  |               ▼                              ▼                                ▼               |  |
|  |   +---------------------------------------------------------------------------------------+   |  |
|  |   |                          AI Content & Visual Media Synthesizer                        |   |  |
|  |   |  - Prompt Synthesis (Feed 1:1, 4:5; Story 9:16)                                       |   |  |
|  |   |  - Gemini / OpenAI REST Client & Procedural Fallback Canvas                           |   |  |
|  |   |  - Aspect Ratio & Safe-Zone Enforcement (1080x1080, 1080x1920)                        |   |  |
|  |   +---------------------------------------------------------------------------------------+   |  |
|  |                                              │                                                |  |
|  |                                              ▼                                                |  |
|  |   +---------------------------------------------------------------------------------------+   |  |
|  |   |                          Human-in-the-Loop Publishing Approval Gate                   |   |  |
|  |   |  - Strict FSM: GENERATING -> PENDING_APPROVAL -> (APPROVED | REJECTED)                 |   |  |
|  |   |  - Zero-Auto-Publish Invariant (Never publish while PENDING_APPROVAL)                  |   |  |
|  |   |  - Explicit Owner Approval / Rejection API & Chat Command Dispatch                     |   |  |
|  |   +---------------------------------------------------------------------------------------+   |  |
|  |               │                                                               │               |  |
|  |               ▼                                                               ▼               |  |
|  |   +-----------------------+     +--------------------------+     +------------------------+   |  |
|  |   | Custom Chat HTTP/SSE  |     | RBAC & Auth Security     |     | Asynchronous Tasks     |   |  |
|  |   | - Non-blocking Socket |     | - ROLE_OWNER (Admin)     |     | - Background Worker    |   |  |
|  |   | - Channels & DMs      |     | - ROLE_FAMILY_MEMBER     |     | - Ring Buffer Queue    |   |  |
|  |   | - Embedded Web SPA    |     | - Audit Trail Logging    |     | - Status Reporting     |   |  |
|  |   +-----------------------+     +--------------------------+     +------------------------+   |  |
|  |               │                                                               │               |  |
|  |               +------------------------------+--------------------------------+               |  |
|  |                                              ▼                                                |  |
|  |   +---------------------------------------------------------------------------------------+   |  |
|  |   |                          Crash-Resilient Persistence Layer                            |   |  |
|  |   |  - SQLite3 with Write-Ahead Logging (WAL mode, PRAGMA synchronous=NORMAL)             |   |  |
|  |   |  - Atomic Write-Rename with Directory fsync (atomic_write_file)                       |   |  |
|  |   |  - Systems Core Arena Bump Allocators & Checksummed WAL (sys_core, sys_wal)           |   |  |
|  |   +---------------------------------------------------------------------------------------+   |  |
|  +-----------------------------------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------------------------------+
```

---

## 2. 36-Feature Inventory Mapped to Milestones M1-M5

The complete system capability is partitioned into 36 verifiable features across 5 development milestones:

| # | Feature Name | Milestone | Category | Description | Primary Interface / Contract |
|---|--------------|-----------|----------|-------------|------------------------------|
| 1 | System Configuration & .env Loader | M1 | Config | Robust loader parsing `.env` files and process environment variables with typed fallbacks and mock toggles. | `config.h`, `config_load()` |
| 2 | Crash-Resilient SQLite3 WAL Engine | M1 | Storage | SQLite3 database initialization configuring `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` with foreign key enforcement. | `db.h`, `db_init()` |
| 3 | User & Session Schema & CRUD | M1 | Storage | Database tables `users` and `sessions` with creation, lookup, session minting, and expiration queries. | `db.h`, `db_user_*`, `db_session_*` |
| 4 | Channel & Message Schema & CRUD | M1 | Storage | Tables `channels` and `messages` supporting public family channels, direct messages, and cursor pagination. | `db.h`, `db_channel_*`, `db_message_*` |
| 5 | Draft & Publishing Queue Schema & CRUD | M1 | Storage | Table `drafts` tracking post and story concepts, aspect ratios, media file paths, states, and approval timestamps. | `db.h`, `db_draft_*` |
| 6 | Task Engine Schema & CRUD | M1 | Storage | Table `tasks` supporting background task execution states (`PENDING`, `RUNNING`, `COMPLETED`, `FAILED`). | `db.h`, `db_task_*` |
| 7 | Knowledge Base Schema & CRUD | M1 | Storage | Table `knowledge_items` storing categorized items (`MOVIE`, `RECIPE`, `QUOTE`, `BOOK`) and external sync states. | `db.h`, `db_knowledge_*` |
| 8 | Security Audit Trail Schema & CRUD | M1 | Storage | Table `audit_log` recording immutable security events, admin decisions, login attempts, and RBAC violations. | `db.h`, `db_audit_*` |
| 9 | Zero-Heap Arena Allocators | M1 | Systems Core | Monotonic bump-pointer memory arena with AVX-512 64-byte alignment, scoped scratchpads (`ArenaTemp`), and O(1) rollback. | `sys_core.h`, `arena_alloc()` |
| 10 | Length-Prefixed Bounded Slices | M1 | Systems Core | Safe non-owning borrowed byte slices (`ByteSlice`) with strict bounds checking, slicing, and constant-time comparisons. | `sys_core.h`, `byte_slice_*` |
| 11 | Power-Safe Atomic Write-Rename | M1 | Systems Core | Crash-resilient file persistence writing to temporary sibling, fsyncing file and parent directory, then atomically renaming. | `sys_core.h`, `atomic_write_file()` |
| 12 | Write-Ahead Logging Engine | M1 | Systems Core | Checksummed (CRC-32/Fletcher-32) append-only logging with torn-write auto-recovery and checkpoint truncation. | `sys_wal.h`, `wal_*` |
| 13 | Mock External API Test Daemon | M1 | Testing | Standalone pure C daemon simulating Instagram Webhook/Graph API, Gutenberg downloads, Google Books upload, and AI generation. | `mock_external_apis.h` |
| 14 | Instagram Webhook Receiver Endpoint | M2 | Messaging | Non-blocking HTTP receiver handling GET verification (`hub.challenge`) and POST payload ingress with `X-Hub-Signature-256` verification. | `instagram_api.h`, `webhook_handle_*` |
| 15 | Webhook Payload Parser & Deduplication | M2 | Messaging | Decodes incoming Instagram messaging events into C structures, filters echoes, and deduplicates retried message IDs via ring buffer. | `instagram_api.h`, `webhook_parse()` |
| 16 | Direct Message Auto-Reply FSM | M2 | Messaging | Contextual auto-reply state machine enforcing the 24-hour Meta messaging window policy and per-user rate limits. | `instagram_api.h`, `autoreply_tick()` |
| 17 | Structured Knowledge Extractor | M2 | Knowledge | Text parsing engine classifying incoming messages into `MOVIE`, `RECIPE`, `QUOTE`, and `BOOK`, extracting title and creator metadata. | `knowledge_extractor.h` |
| 18 | Public Domain Repository Crawler | M2 | Book Pipeline | Discovery client querying open repositories (Project Gutenberg/Gutendex, Standard Ebooks, Internet Archive) for free editions. | `book_pipeline.h`, `book_search()` |
| 19 | EPUB/PDF Downloader & Header Verifier | M2 | Book Pipeline | HTTP client streaming book files, verifying file format magic bytes (`PK\x03\x04` for EPUB, `%PDF-` for PDF), and computing SHA-256 hash. | `book_pipeline.h`, `book_download()` |
| 20 | Google Service Account RFC 7523 JWT | M2 | Book Pipeline | Pure C RSA-SHA256 (RS256) JWT assertion generator and OAuth2 token exchange via OpenSSL `EVP_DigestSign` without runtime scripts. | `book_pipeline.h`, `google_auth_*` |
| 21 | Google Play Books Multipart Uploader | M2 | Book Pipeline | Streaming client uploading verified EPUB/PDF files to Google Play Books library using multipart MIME volume API. | `book_pipeline.h`, `google_upload()` |
| 22 | Concept & Caption Prompt Synthesizer | M3 | AI Content | Structured prompt engine building caption text, engaging hooks, call-to-actions, and 5-15 relevant hashtags from knowledge notes. | `ai_generator.h`, `ai_prompt_build()` |
| 23 | AI Service Client (Gemini & OpenAI) | M3 | AI Content | Native HTTP client querying Gemini / OpenAI endpoints via `libcurl` with exponential backoff and offline mock mode fallbacks. | `ai_generator.h`, `ai_query_text()` |
| 24 | Feed Post Visual Synthesizer (1:1 & 4:5) | M3 | AI Content | Synthesizes visual assets conforming strictly to Instagram feed post specifications (1080x1080 square or 1080x1350 portrait). | `ai_generator.h`, `ai_generate_post()` |
| 25 | Story Visual Synthesizer (9:16) | M3 | AI Content | Synthesizes vertical media (1080x1920) enforcing top/bottom 250px safe-zone margins clear of critical typography. | `ai_generator.h`, `ai_generate_story()` |
| 26 | Procedural Canvas Image Generator | M3 | AI Content | Built-in software rasterizer generating valid JPEG/BMP test image assets with gradients and typography for offline test runs. | `ai_generator.h`, `canvas_render_*` |
| 27 | Asset Storage & Media Preview Handler | M3 | AI Content | Atomic file storage in `data/media/` and HTTP serving for chat preview cards. | `ai_generator.h`, `media_serve_*` |
| 28 | Non-Blocking Pure C HTTP/1.1 Server | M4 | Chat Server | POSIX socket / epoll HTTP daemon delivering embedded single-page frontend assets and routing REST endpoints. | `chat_server.h`, `server_listen()` |
| 29 | Server-Sent Events (SSE) Stream Pusher | M4 | Chat Server | Real-time push connection (`/api/chat/stream`) broadcasting messages and draft approval cards to connected browser clients. | `chat_server.h`, `sse_broadcast()` |
| 30 | User Auth & Session Minting | M4 | Security | Salted SHA-256 password hashing, constant-time verification, and CSPRNG session token minting. | `rbac.h`, `auth_login()`, `auth_register()` |
| 31 | Role-Based Access Control (RBAC) Guard | M4 | Security | Enforces `ROLE_OWNER` vs `ROLE_FAMILY_MEMBER` boundaries across all REST routes, blocking non-owners with HTTP 403. | `rbac.h`, `rbac_check_permission()` |
| 32 | In-Chat Administrative Command Router | M4 | Chat Commands | Parses slash commands (`/approve`, `/reject`, `/drafts`, `/task`, `/status`), executing for owner and rejecting non-owners. | `chat_server.h`, `chat_dispatch_cmd()` |
| 33 | Responsive Single-Page Web/Mobile SPA | M4 | Frontend | Embedded responsive HTML5/CSS/Vanilla JS interface for family chat channels, direct messages, task logs, and draft cards. | `web/index.html`, `web/app.js` |
| 34 | Asynchronous Task Worker Dispatcher | M4 | Task Engine | Background event loop processing background jobs (AI post/story generation, book ingestion, Instagram DM sync). | `chat_server.h`, `task_worker_tick()` |
| 35 | Human-in-the-Loop Publishing Approval FSM | M5 | Approval Gate | Strict deterministic state machine governing drafts (`GENERATING` -> `PENDING_APPROVAL` -> `APPROVED` | `REJECTED` -> `PUBLISHED` | `CANCELLED`), guaranteeing zero auto-publishing in unapproved states. | `approval_gate.h`, `approval_gate_*` |
| 36 | Instagram Graph API Container & Publisher | M5 | Publisher | Two-step Instagram Business publishing client creating container (`POST /{ig_id}/media`) and executing publishing (`POST /{ig_id}/media_publish`) only after explicit owner approval. | `approval_gate.h`, `publisher_exec()` |

---

## 3. Milestone Definitions & Dependency Chain

```
[Milestone M1: Foundations, Storage & Config]
      │
      ├──────────────────────────────┐
      ▼                              ▼
[Milestone M2: External Ingestion]  [Milestone M3: AI & Visual Media]
      │                              │
      └──────────────┬───────────────┘
                     ▼
[Milestone M4: Custom Family Chat, Web UI & RBAC]
                     │
                     ▼
[Milestone M5: Publishing Approval Gate, Container Publisher & E2E Integration]
```

### Milestone M1: Foundations, Storage, Configuration & Verification Infrastructure
- **Deliverables**:
  - Directory structure, `.gitignore`, `PROJECT.md`, `.env.example`.
  - Hardened C11 `Makefile` with targets `all`, `test`, `sanitize`, `sast`, `check`, `clean`.
  - Configuration loader (`include/config.h`, `src/config.c`).
  - Crash-resilient SQLite3 WAL database engine (`include/db.h`, `src/db.c`).
  - Systems Core utilities (`include/sys_core.h`, `src/sys_core.c`, `include/sys_wal.h`, `src/sys_wal.c`).
  - Mock external API daemon (`tests/mock_external_apis.h`, `tests/mock_external_apis.c`).
  - Unit test suite (`tests/test_config_db.c`).
- **Success Criteria**: 100% clean compilation (`-Wall -Wextra -Werror -O2`), 100% test pass rate under AddressSanitizer/UBSan, 0 warnings under `gcc -fanalyzer`.

### Milestone M2: External Ingestion & Book Pipeline
- **Deliverables**:
  - Instagram Webhook receiver & HMAC-SHA256 signature verifier (`include/instagram_api.h`, `src/instagram_api.c`).
  - Contextual auto-reply FSM and 4-category knowledge extractor (`include/knowledge_extractor.h`, `src/knowledge_extractor.c`).
  - Public domain repository crawler (Gutenberg/Standard/Archive) and EPUB/PDF downloader (`include/book_pipeline.h`, `src/book_pipeline.c`).
  - Pure C RFC 7523 RS256 JWT assertion generator and Google Play Books multipart uploader.
  - Unit test suites (`test_instagram_webhook.c`, `test_knowledge_extractor.c`, `test_book_pipeline.c`).

### Milestone M3: AI Generation & Visual Media Engine
- **Deliverables**:
  - Prompt synthesizer and AI REST client for Gemini / OpenAI (`include/ai_generator.h`, `src/ai_generator.c`).
  - Feed post visual synthesizer (1:1 & 4:5 aspect ratios) and story visual synthesizer (9:16 aspect ratio with 250px safe zones).
  - Procedural canvas rasterizer for offline test execution.
  - Draft creation and atomic media persistence in `data/media/`.
  - Unit test suite (`test_ai_generator.c`).

### Milestone M4: Custom Family Chat, Web UI & RBAC
- **Deliverables**:
  - Non-blocking Pure C HTTP 1.1 / SSE socket server (`include/chat_server.h`, `src/chat_server.c`).
  - Cryptographic user registration, password hashing (salted SHA-256), login, and session token issuance.
  - Role-Based Access Control engine enforcing `ROLE_OWNER` vs `ROLE_FAMILY_MEMBER` (`include/rbac.h`, `src/rbac.c`).
  - Public family channels, direct messaging, message history cursor pagination.
  - Embedded single-page responsive web/mobile frontend (`web/index.html`, `web/style.css`, `web/app.js`).
  - In-chat slash command router (`/approve`, `/reject`, `/task`, `/status`, `/drafts`).
  - Asynchronous background task execution worker.
  - Unit test suite (`test_chat_rbac.c`).

### Milestone M5: Publishing Approval Gate, Container Publisher & E2E Integration
- **Deliverables**:
  - Deterministic publishing approval gate FSM (`include/approval_gate.h`, `src/approval_gate.c`) enforcing the zero-auto-publish invariant.
  - Interactive draft preview cards in Owner chat interface.
  - Instagram Graph API two-step media container creator and publisher (`POST /{ig_id}/media` -> `POST /{ig_id}/media_publish`).
  - Dual-Track Opaque-Box E2E test runner (`tests/e2e_test_runner.c`) executing full end-to-end integration across all 5 milestones.
  - Quality gate verification (`make check`) passing all checks.

---

## 4. Code Layout & Directory Structure

```
/home/randombro/teamwork_projects/instagram_manager/
├── Makefile                          # Hardened C11 Makefile (-Wall -Wextra -Werror -O2)
├── README.md                         # Architecture, build guide, and operational runbook
├── PROJECT.md                        # Master specification & 36-feature inventory
├── .env.example                      # Template for all environment configuration keys
├── .gitignore                        # Git exclusion rules
├── config/
│   └── google_service_account.json.example
├── include/
│   ├── config.h                      # Environment and configuration loader
│   ├── db.h                          # SQLite3 WAL persistence layer & CRUD API
│   ├── sys_core.h                    # Arena allocators, ByteSlice, atomic persistence
│   ├── sys_wal.h                     # Checksummed Write-Ahead Logging engine
│   ├── instagram_api.h               # Webhook receiver & Graph API client (M2)
│   ├── knowledge_extractor.h         # Categorization & entity parser (M2)
│   ├── book_pipeline.h               # Open repository crawler & Play Books uploader (M2)
│   ├── ai_generator.h                # Text & visual post/story concept generator (M3)
│   ├── chat_server.h                 # HTTP/SSE family chat server & task worker (M4)
│   ├── rbac.h                        # RBAC authorization & session tokens (M4)
│   └── approval_gate.h               # Publishing gate state machine & publisher (M5)
├── src/
│   ├── main.c                        # Daemon entrypoint & service lifecycle
│   ├── config.c                      # Configuration & .env parser implementation
│   ├── db.c                          # SQLite3 schema, transactions, and CRUD operations
│   ├── sys_core.c                    # Arena allocators, slices, atomic write implementation
│   ├── sys_wal.c                     # WAL engine implementation
│   ├── instagram_api.c               # Webhook ingress & Graph API implementation (M2)
│   ├── knowledge_extractor.c         # Entity extraction routines (M2)
│   ├── book_pipeline.c               # Book downloading & Google upload (M2)
│   ├── ai_generator.c                # AI prompts & media formatting (M3)
│   ├── chat_server.c                 # HTTP 1.1 / SSE server & static asset handler (M4)
│   ├── rbac.c                        # Password hashing, tokens, and role checks (M4)
│   └── approval_gate.c               # Approval gate state machine & publishing (M5)
├── web/                              # Embedded web/mobile single-page chat frontend
│   ├── index.html                    # Responsive chat layout & owner controls
│   ├── style.css                     # Mobile-first CSS stylesheet
│   └── app.js                        # Client-side messaging, SSE listener, draft cards
├── data/                             # Persistent runtime directory (atomic writes & WAL)
│   ├── instagram_manager.db          # Primary SQLite relational database
│   ├── books/                        # Downloaded EPUB/PDF public domain volumes
│   └── media/                        # Generated image drafts and previews
├── bin/                              # Compiled binaries and test runners
└── tests/
    ├── mock_external_apis.h          # Mock server header
    ├── mock_external_apis.c          # Mock Instagram, Gutenberg, Google, AI server daemon
    ├── test_config_db.c              # Unit tests for config, SQLite WAL, and persistence
    ├── test_instagram_webhook.c      # Unit tests for webhook & auto-reply (M2)
    ├── test_knowledge_extractor.c    # Unit tests for knowledge parsing (M2)
    ├── test_book_pipeline.c          # Unit tests for book crawler & Play Books upload (M2)
    ├── test_ai_generator.c           # Unit tests for AI post/story synthesis (M3)
    ├── test_chat_rbac.c              # Unit tests for chat, sessions, and RBAC guard (M4)
    ├── test_approval_gate.c          # Unit tests for approval gate state machine (M5)
    └── e2e_test_runner.c             # Full opaque-box E2E integration test suite (M5)
```

---

## 5. Interface Contracts (Foundations & Storage)

### 5.1 Configuration Subsystem (`config.h`)
- Structure: `AppConfig` containing typed fields for all services, ports, paths, credentials, and mock flags.
- Function: `int config_load(AppConfig *cfg, const char *env_path)`:
  - If `env_path` is non-NULL and exists, parses key-value pairs (`KEY=VALUE`, ignoring comments `#` and trimming whitespace).
  - Merges with system environment variables (`getenv()`) allowing overrides.
  - Applies safe defaults for ports (`8080`), database paths (`data/instagram_manager.db`), and mock flags (`AI_MOCK_MODE=1`, `MOCK_EXTERNAL_APIS=1`).

### 5.2 SQLite3 WAL Persistence Subsystem (`db.h`)
- Connection: `sqlite3 *` wrapped in `Database` context handle.
- Function: `int db_open(const char *db_path, Database **out_db)`:
  - Opens database file or `:memory:`.
  - Configures `PRAGMA journal_mode = WAL;`.
  - Configures `PRAGMA synchronous = NORMAL;`.
  - Configures `PRAGMA foreign_keys = ON;`.
  - Executes schema initialization DDL (creating all 8 core tables and indices if not existing).
- Transactional Safety:
  - `int db_begin(Database *db)`
  - `int db_commit(Database *db)`
  - `int db_rollback(Database *db)`
- Atomic Write-Rename:
  - `int atomic_write_file(const char *final_path, const void *data, size_t len)`
  - Writes data to temporary sibling (`<final_path>.tmp.<pid>`), syncs file (`fsync`), closes, atomically renames to `<final_path>`, and fsyncs parent directory to ensure directory entry permanence.
