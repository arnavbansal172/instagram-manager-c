# Instagram Manager & Custom Family Chat Application

A production-grade, hardened Pure C (C99/C11) Instagram business account management system integrated with a custom family chat web application, public domain book ingestion pipeline, automated AI post/story synthesis, and an unyielding human-in-the-loop owner publishing approval gate.

---

## Architecture & Hardware Invariants

- **Language & Standards**: Exclusively Pure C (standard C11, ISO/IEC 9899:2011, POSIX.1-2008). Zero high-level scripting runtime dependencies (no Python, no Node.js).
- **Target Platform**: Linux x86_64 (11th Gen Intel Core i3-1125G4 Tiger Lake, AVX2, AVX-512, VNNI).
- **Toolchain Hardening**: GCC with full defense-in-depth flags:
  `-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -ftrivial-auto-var-init=zero -fstack-clash-protection -fPIE -pie -Wl,-z,relro,-z,now`.
- **Crash-Resilient Persistence**: Operating 24/7 on direct AC mains with no battery. All database state is managed via SQLite3 in Write-Ahead Logging mode (`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`). Binary media assets and downloaded books persist via atomic write-rename (`atomic_write_file()`) with directory `fsync` to guarantee integrity across unexpected power interruptions.
- **Memory Model**: Bump-pointer arena allocators (`Arena` in `sys_core.h`), length-prefixed borrowed slices (`ByteSlice`), and circular ring buffers. Zero dynamic heap allocation in hot paths.
- **Dongle Flash Safety**: Prohibits dangerous raw MTD access and flashing AT commands (`AT^GODLOAD`, `AT^NVWREX`, `AT^FLASH`, `DATALOCK`) to safeguard paired Huawei E3372h 4G cellular dongle flash memory.

---

## 36-Feature Inventory Summary

The system is organized into 5 milestones (see `PROJECT.md` for full breakdown):

1. **M1: Foundations & Storage**:
   - Environment and `.env` loader with typed fallbacks (`config.h`, `config.c`).
   - SQLite3 WAL relational database engine and 8-table transactional CRUD (`db.h`, `db.c`).
   - Hardened Systems Core utilities: Arena allocators, `ByteSlice`, `atomic_write_file()`, and checksummed WAL logging (`sys_core.h/c`, `sys_wal.h/c`).
   - Offline mock external API daemon simulating Instagram Graph API, Gutenberg downloads, Google Books upload, and AI completions (`mock_external_apis.h/c`).
   - Hardened Makefile with complete quality gate targets (`all`, `test`, `sanitize`, `sast`, `check`).
2. **M2: External Ingestion & Book Pipeline**:
   - Instagram Webhook receiver (`POST /api/webhook/instagram`) with `X-Hub-Signature-256` HMAC-SHA256 validation.
   - 24-hour window auto-reply FSM and 4-category knowledge extractor (`MOVIE`, `RECIPE`, `QUOTE`, `BOOK`).
   - Public domain repository crawler (Gutenberg, Standard Ebooks, Internet Archive) and EPUB/PDF downloader.
   - RFC 7523 RS256 JWT bearer token generator and Google Play Books multipart uploader.
3. **M3: AI Generation & Visual Media Engine**:
   - Prompt engineering engine generating caption text, hooks, and 5-15 relevant hashtags.
   - Feed post visual synthesizer (1:1 and 4:5 aspect ratios) and story synthesizer (9:16 with 250px safe zones).
   - Built-in procedural canvas rasterizer for offline deterministic testing.
4. **M4: Custom Family Chat, Web UI & RBAC**:
   - Non-blocking Pure C HTTP 1.1 / SSE socket daemon.
   - Role-Based Access Control enforcing `ROLE_OWNER` vs `ROLE_FAMILY_MEMBER`.
   - In-chat slash command router (`/approve`, `/reject`, `/task`, `/status`, `/drafts`).
   - Embedded responsive web/mobile single-page chat application (`web/index.html`).
   - Background asynchronous task dispatcher queue.
5. **M5: Publishing Approval Gate & E2E Integration**:
   - Deterministic publishing approval gate FSM strictly preventing unapproved publication.
   - Owner interactive draft preview cards.
   - Instagram Graph API two-step container creator and publisher (`POST /{ig_id}/media` -> `POST /{ig_id}/media_publish`).
   - Dual-track opaque-box E2E test runner (`bin/e2e_test_runner`).

---

## Directory Structure

```
├── Makefile                          # Hardened C11 Makefile (-Wall -Wextra -Werror -O2)
├── README.md                         # Project documentation and operational guide
├── PROJECT.md                        # Master specification & 36-feature inventory
├── .env.example                      # Template for all environment configuration keys
├── .gitignore                        # Git exclusion rules
├── config/
│   └── google_service_account.json.example
├── include/
│   ├── config.h                      # Environment and configuration loader
│   ├── db.h                          # SQLite3 WAL persistence layer & CRUD API
│   ├── sys_core.h                    # Arena allocators, ByteSlice, atomic persistence
│   └── sys_wal.h                     # Checksummed Write-Ahead Logging engine
├── src/
│   ├── config.c                      # Configuration & .env parser implementation
│   ├── db.c                          # SQLite3 schema, transactions, and CRUD operations
│   ├── sys_core.c                    # Arena allocators, slices, atomic write implementation
│   └── sys_wal.c                     # WAL engine implementation
├── web/                              # Embedded web/mobile single-page chat frontend
├── data/                             # Persistent runtime directory (atomic writes & WAL)
│   ├── books/                        # Downloaded EPUB/PDF public domain volumes
│   └── media/                        # Generated image drafts and previews
├── bin/                              # Compiled binaries and static libraries
└── tests/
    ├── mock_external_apis.h          # Mock server header
    ├── mock_external_apis.c          # Mock external API daemon
    └── test_config_db.c              # Unit test runner for foundations & storage
```

---

## Quick Start & Verification

### Build Libraries and Mock Daemon
```bash
make all
```

### Run Hardened Unit Tests
```bash
make test
```

### Run Sanitizer Quality Gate (AddressSanitizer + UndefinedBehaviorSanitizer)
```bash
make sanitize
```

### Run Static Analysis (GCC -fanalyzer)
```bash
make sast
```

### Run Hardware Safety Audit
```bash
make check-dongle-safety
```

### Run Full Quality Gate
```bash
make check
```
