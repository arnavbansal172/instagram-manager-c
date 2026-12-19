/**
 * @file e2e_runner.c
 * @brief Main Entrypoint for Opaque-Box E2E Test Runner.
 *
 * Compiles to bin/e2e_test_runner.
 * Supported CLI flags:
 *   --all          Run all 4 test tiers (Tier 1-4)
 *   --tier <N>     Run only specific tier (1, 2, 3, or 4)
 *   --json [path]  Generate structured JSON report (default: test_results.json)
 *   --help, -h     Show usage information
 */

#include "e2e_test_harness.h"
#include <curl/curl.h>

static void print_usage(const char *prog) {
    printf("%sUsage:%s %s [OPTIONS]\n\n", COLOR_WHITE, COLOR_RESET, prog);
    printf("Options:\n");
    printf("  --all              Execute all 4 E2E test tiers (default)\n");
    printf("  --tier <1-4>       Execute only the specified tier:\n");
    printf("                       1 = Feature Coverage (Isolation, R1-R5)\n");
    printf("                       2 = Boundary & Corner Cases\n");
    printf("                       3 = Pairwise Cross-Feature Combinations\n");
    printf("                       4 = Real-World Multi-User Scenarios\n");
    printf("  --json [path]      Export structured test report to JSON file\n");
    printf("                       (defaults to 'test_results.json' if omitted)\n");
    printf("  -h, --help         Display this help message and exit\n\n");
}

int main(int argc, char **argv) {
    int tier_filter = 0; /* 0 = all */
    const char *json_path = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--all") == 0) {
            tier_filter = 0;
        } else if (strcmp(argv[i], "--tier") == 0) {
            if (i + 1 < argc) {
                tier_filter = atoi(argv[++i]);
                if (tier_filter < 1 || tier_filter > 4) {
                    fprintf(stderr, "%sError: Invalid tier %d. Must be 1, 2, 3, or 4.%s\n",
                            COLOR_RED, tier_filter, COLOR_RESET);
                    return 2;
                }
            } else {
                fprintf(stderr, "%sError: --tier requires an argument (1-4).%s\n",
                        COLOR_RED, COLOR_RESET);
                return 2;
            }
        } else if (strcmp(argv[i], "--json") == 0) {
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                json_path = argv[++i];
            } else {
                json_path = "test_results.json";
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "%sError: Unrecognized option '%s'. Use --help for usage.%s\n",
                    COLOR_RED, argv[i], COLOR_RESET);
            return 2;
        }
    }

    /* Initialize curl global state */
    curl_global_init(CURL_GLOBAL_ALL);

    /* Start embedded mock external API server on local ephemeral port */
    if (e2e_start_mock_server(MOCK_SERVER_DEFAULT_PORT) != 0) {
        fprintf(stderr, "%sError: Failed to bind mock external API server on port %d.%s\n",
                COLOR_RED, MOCK_SERVER_DEFAULT_PORT, COLOR_RESET);
        curl_global_cleanup();
        return 1;
    }

    /* Register test suites across all 4 tiers */
    register_tier1_feature_tests();
    register_tier2_boundary_tests();
    register_tier3_combination_tests();
    register_tier4_scenario_tests();

    /* Execute selected suite */
    int res = e2e_run_suite(tier_filter, json_path);

    /* Clean shutdown */
    e2e_stop_mock_server();
    curl_global_cleanup();

    return res;
}
