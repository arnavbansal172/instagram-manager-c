# ==============================================================================
# Hardened Pure C Makefile for Instagram Business Manager & Family Chat System
# Host Architecture: Intel Tiger Lake x86_64, Linux, AC Mains Operation
# Compliance: C11 (ISO/IEC 9899:2011), POSIX.1-2008, SEI CERT C, MISRA C:2012
# ==============================================================================

CC ?= gcc
AR ?= ar
RM ?= rm -rf

# Standard & Warning Flags
CFLAGS_BASE = -std=c11 -Wall -Wextra -Werror -O2
CFLAGS_INC  = -Iinclude -Itests

# Full Defense-in-Depth Hardening Flags
CFLAGS_HARDEN = -D_FORTIFY_SOURCE=3 \
                -fstack-protector-strong \
                -ftrivial-auto-var-init=zero \
                -fstack-clash-protection \
                -fPIE

LDFLAGS_HARDEN = -pie -Wl,-z,relro,-z,now

# Libraries
LDLIBS = -lsqlite3 -lcrypto -lssl -lcurl -pthread

CFLAGS  = $(CFLAGS_BASE) $(CFLAGS_INC) $(CFLAGS_HARDEN)
LDFLAGS = $(LDFLAGS_HARDEN)

# Sanitizer Flags
CFLAGS_SAN  = -std=c11 -Wall -Wextra -Werror -O1 -g \
              -fsanitize=address,undefined -fno-omit-frame-pointer \
              $(CFLAGS_INC)
LDFLAGS_SAN = -fsanitize=address,undefined -pthread

# Directories
SRC_DIR   = src
INC_DIR   = include
TESTS_DIR = tests
BIN_DIR   = bin
DATA_DIR  = data

# Sources & Objects
LIB_SRCS = $(SRC_DIR)/sys_core.c \
           $(SRC_DIR)/sys_wal.c \
           $(SRC_DIR)/config.c \
           $(SRC_DIR)/db.c \
           $(SRC_DIR)/instagram_api.c \
           $(SRC_DIR)/knowledge_extractor.c \
           $(SRC_DIR)/book_pipeline.c \
           $(SRC_DIR)/ai_generator.c

LIB_OBJS = $(LIB_SRCS:.c=.o)

LIB_TARGET = $(BIN_DIR)/libinstamgr.a
MOCK_DAEMON = $(BIN_DIR)/mock_external_apis_daemon
TEST_BIN   = $(BIN_DIR)/test_config_db
TEST_SAN_BIN = $(BIN_DIR)/test_config_db_sanitized
TEST_M2_BIN   = $(BIN_DIR)/test_m2_ingestion
TEST_M2_SAN_BIN = $(BIN_DIR)/test_m2_ingestion_sanitized
TEST_M3_BIN   = $(BIN_DIR)/test_m3_ai
TEST_M3_SAN_BIN = $(BIN_DIR)/test_m3_ai_sanitized

# ==============================================================================
# Primary Targets
# ==============================================================================

.PHONY: all test sanitize sast check check-dongle-safety e2e clean

all: $(LIB_TARGET) $(MOCK_DAEMON)

# Static Library Target
$(LIB_TARGET): $(LIB_OBJS) | $(BIN_DIR)
	@echo " [AR] $@"
	@$(AR) rcs $@ $^

# Object Compilation Rule
$(SRC_DIR)/%.o: $(SRC_DIR)/%.c | $(BIN_DIR)
	@echo " [CC] $<"
	@$(CC) $(CFLAGS) -c $< -o $@

# Mock Daemon Binary
$(MOCK_DAEMON): $(TESTS_DIR)/mock_external_apis.c | $(BIN_DIR)
	@echo " [CC] $@"
	@$(CC) $(CFLAGS) -DMOCK_STANDALONE $< $(LDFLAGS) $(LDLIBS) -o $@

# Unit Test Runners
$(TEST_BIN): $(TESTS_DIR)/test_config_db.c $(TESTS_DIR)/mock_external_apis.c $(LIB_TARGET) | $(BIN_DIR)
	@echo " [CC] $@"
	@$(CC) $(CFLAGS) $< $(TESTS_DIR)/mock_external_apis.c $(LIB_TARGET) $(LDFLAGS) $(LDLIBS) -o $@

$(TEST_M2_BIN): $(TESTS_DIR)/test_m2_ingestion.c $(TESTS_DIR)/mock_external_apis.c $(LIB_TARGET) | $(BIN_DIR)
	@echo " [CC] $@"
	@$(CC) $(CFLAGS) $< $(TESTS_DIR)/mock_external_apis.c $(LIB_TARGET) $(LDFLAGS) $(LDLIBS) -o $@

$(TEST_M3_BIN): $(TESTS_DIR)/test_m3_ai.c $(TESTS_DIR)/mock_external_apis.c $(LIB_TARGET) | $(BIN_DIR)
	@echo " [CC] $@"
	@$(CC) $(CFLAGS) $< $(TESTS_DIR)/mock_external_apis.c $(LIB_TARGET) $(LDFLAGS) $(LDLIBS) -o $@

test: $(TEST_BIN) $(TEST_M2_BIN) $(TEST_M3_BIN)
	@echo "\n=== Running Unit Tests ==="
	@./$(TEST_BIN)
	@./$(TEST_M2_BIN)
	@./$(TEST_M3_BIN)

# Opaque-Box E2E Test Suite (Track B)
E2E_RUNNER = $(BIN_DIR)/e2e_test_runner
E2E_SRCS   = $(TESTS_DIR)/e2e/e2e_test_harness.c \
             $(TESTS_DIR)/e2e/test_tier1_features.c \
             $(TESTS_DIR)/e2e/test_tier2_boundaries.c \
             $(TESTS_DIR)/e2e/test_tier3_combinations.c \
             $(TESTS_DIR)/e2e/test_tier4_scenarios.c \
             $(TESTS_DIR)/e2e/e2e_runner.c

$(E2E_RUNNER): $(E2E_SRCS) $(LIB_TARGET) | $(BIN_DIR)
	@echo " [CC] $@"
	@$(CC) $(CFLAGS) -I$(TESTS_DIR)/e2e $^ $(LDFLAGS) $(LDLIBS) -o $@

e2e: $(E2E_RUNNER)
	@echo "\n=== Running Opaque-Box E2E Test Suite ==="
	@./$(E2E_RUNNER) --all --json test_results.json

# Sanitized Build & Execution (AddressSanitizer + UndefinedBehaviorSanitizer)
$(TEST_SAN_BIN): $(TESTS_DIR)/test_config_db.c $(TESTS_DIR)/mock_external_apis.c $(LIB_SRCS) | $(BIN_DIR)
	@echo " [SAN] $@"
	@$(CC) $(CFLAGS_SAN) $^ $(LDFLAGS_SAN) $(LDLIBS) -o $@

$(TEST_M2_SAN_BIN): $(TESTS_DIR)/test_m2_ingestion.c $(TESTS_DIR)/mock_external_apis.c $(LIB_SRCS) | $(BIN_DIR)
	@echo " [SAN] $@"
	@$(CC) $(CFLAGS_SAN) $^ $(LDFLAGS_SAN) $(LDLIBS) -o $@

$(TEST_M3_SAN_BIN): $(TESTS_DIR)/test_m3_ai.c $(TESTS_DIR)/mock_external_apis.c $(LIB_SRCS) | $(BIN_DIR)
	@echo " [SAN] $@"
	@$(CC) $(CFLAGS_SAN) $^ $(LDFLAGS_SAN) $(LDLIBS) -o $@

sanitize: $(TEST_SAN_BIN) $(TEST_M2_SAN_BIN) $(TEST_M3_SAN_BIN)
	@echo "\n=== Running Sanitized Quality Gate (ASan + UBSan) ==="
	@ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:fast_unwind_on_malloc=0 ./$(TEST_SAN_BIN)
	@ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:fast_unwind_on_malloc=0 ./$(TEST_M2_SAN_BIN)
	@ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:fast_unwind_on_malloc=0 ./$(TEST_M3_SAN_BIN)

# Static Analysis (GCC -fanalyzer)
sast:
	@echo "\n=== Running Static Analysis (gcc -fanalyzer) ==="
	@$(CC) -fanalyzer $(CFLAGS_BASE) $(CFLAGS_INC) -c $(LIB_SRCS)
	@$(CC) -fanalyzer $(CFLAGS_BASE) $(CFLAGS_INC) -c $(TESTS_DIR)/mock_external_apis.c
	@$(RM) sys_core.o sys_wal.o config.o db.o instagram_api.o knowledge_extractor.o book_pipeline.o ai_generator.o mock_external_apis.o
	@echo " [PASS] Zero static analysis defects detected by gcc -fanalyzer."

# Hardware Safety Audit Gate: Prohibit forbidden Huawei E3372h flash/MTD commands
check-dongle-safety:
	@echo "\n=== Running Dongle Flash Safety Audit ==="
	@! grep -rnE "AT\^(GODLOAD|NVWREX|FLASH)|DATALOCK|/dev/mtd" $(SRC_DIR) $(INC_DIR) $(TESTS_DIR) || \
		(echo " [FAIL] Forbidden flash/MTD command detected in source code!" && exit 1)
	@echo " [PASS] Dongle safety audit passed: Zero dangerous flash/MTD commands found."

# Full Quality Gate
check: check-dongle-safety test sanitize sast
	@echo "\n=============================================================="
	@echo " [QUALITY GATE PASSED] All tests, sanitizers & SAST green!"
	@echo "=============================================================="

# Directory creation
$(BIN_DIR):
	@mkdir -p $(BIN_DIR)

# Cleanup
clean:
	@$(RM) $(SRC_DIR)/*.o $(BIN_DIR)/* /tmp/test_instagram_* /tmp/test_atomic_* *.o
	@echo " [CLEAN] Cleaned build artifacts."
