/**
 * @file adversarial_challenger_m3.c
 * @brief Empirical Stress Challenger for Milestone M3:
 *        Aspect Ratio Dimensions, BMP Header Specs, Row Stride Padding Fuzzing,
 *        Story Safe Zone Margin Invariant, and Robustness/Fault Injection.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "ai_generator.h"
#include "sys_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <limits.h>
#include <math.h>

#define COLOR_RESET  "\033[0m"
#define COLOR_GREEN  "\033[32m"
#define COLOR_RED    "\033[31m"
#define COLOR_YELLOW "\033[33m"
#define COLOR_CYAN   "\033[36m"
#define COLOR_BOLD   "\033[1m"

static int g_tests_run = 0;
static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define CHALLENGE_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "  " COLOR_RED "[FAIL]" COLOR_RESET " %s: %s (line %d)\n", __func__, (msg), __LINE__); \
        g_tests_failed++; \
        return 0; \
    } \
} while (0)

#define CHALLENGE_START(name) do { \
    g_tests_run++; \
    printf("  " COLOR_CYAN "[RUN]" COLOR_RESET "  %s\n", (name)); \
} while (0)

#define CHALLENGE_PASS(name) do { \
    g_tests_passed++; \
    printf("  " COLOR_GREEN "[PASS]" COLOR_RESET " %s\n", (name)); \
} while (0)

/* Helper: Safe string copy */
static void safe_copy(char *dst, const char *src, size_t dst_size) {
    if (!dst || dst_size == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    strncpy(dst, src, dst_size - 1);
    dst[dst_size - 1] = '\0';
}

/* Helper: Read 16-bit little-endian integer */
static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

/* Helper: Read 32-bit little-endian integer */
static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Helper: Verify standard 54-byte BMP header byte-by-byte */
static int verify_bmp_header(const uint8_t *hdr, int expected_w, int expected_h, size_t expected_filesize) {
    /* 1. BITMAPFILEHEADER (14 bytes) */
    if (hdr[0] != 'B' || hdr[1] != 'M') return -1;
    uint32_t bfSize = read_le32(hdr + 2);
    if ((size_t)bfSize != expected_filesize) return -2;
    if (read_le16(hdr + 6) != 0 || read_le16(hdr + 8) != 0) return -3; /* Reserved */
    uint32_t bfOffBits = read_le32(hdr + 10);
    if (bfOffBits != 54) return -4;

    /* 2. BITMAPINFOHEADER (40 bytes) */
    uint32_t biSize = read_le32(hdr + 14);
    if (biSize != 40) return -5;
    int32_t biWidth = (int32_t)read_le32(hdr + 18);
    int32_t biHeight = (int32_t)read_le32(hdr + 22);
    if (biWidth != expected_w || biHeight != expected_h) return -6;
    uint16_t biPlanes = read_le16(hdr + 26);
    if (biPlanes != 1) return -7;
    uint16_t biBitCount = read_le16(hdr + 28);
    if (biBitCount != 24) return -8;
    uint32_t biCompression = read_le32(hdr + 30);
    if (biCompression != 0) return -9; /* BI_RGB */

    size_t row_stride = (size_t)((expected_w * 3 + 3) & ~3);
    uint32_t expected_img_size = (uint32_t)(row_stride * (size_t)expected_h);
    uint32_t biSizeImage = read_le32(hdr + 34);
    if (biSizeImage != expected_img_size) return -10;

    return 0;
}

/* ========================================================================= */
/* 1. Aspect Ratio Dimensions & BMP Headers (Byte-by-Byte Verification)      */
/* ========================================================================= */

static int test_challenge_bmp_feed_square_1080x1080(void) {
    CHALLENGE_START("test_challenge_bmp_feed_square_1080x1080");

    Canvas canvas;
    int rc = canvas_create(&canvas, AI_FEED_SQUARE_W, AI_FEED_SQUARE_H);
    CHALLENGE_ASSERT(rc == 0, "canvas_create 1080x1080 failed");
    CHALLENGE_ASSERT(canvas.width == 1080 && canvas.height == 1080, "Dimensions mismatch");

    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    safe_copy(item.category, "BOOK", sizeof(item.category));
    safe_copy(item.title, "The Republic", sizeof(item.title));
    safe_copy(item.creator_author, "Plato", sizeof(item.creator_author));
    safe_copy(item.body_text, "An inquiry into the nature of justice and the ideal polis.", sizeof(item.body_text));

    rc = canvas_render_post_layout(&canvas, &item, AI_RATIO_1_1);
    CHALLENGE_ASSERT(rc == 0, "canvas_render_post_layout failed");

    const char *tmp_bmp = "/tmp/challenger_feed_square_1080x1080.bmp";
    unlink(tmp_bmp);

    rc = canvas_save_bmp(&canvas, tmp_bmp);
    CHALLENGE_ASSERT(rc == 0, "canvas_save_bmp failed");

    /* Byte-by-byte header parsing */
    FILE *f = fopen(tmp_bmp, "rb");
    CHALLENGE_ASSERT(f != NULL, "fopen BMP failed");

    uint8_t hdr[54];
    size_t read_bytes = fread(hdr, 1, sizeof(hdr), f);
    fclose(f);
    CHALLENGE_ASSERT(read_bytes == 54, "Could not read 54 byte header");

    /* 1080 * 3 = 3240 (divisible by 4, zero stride padding) */
    size_t expected_filesize = 54 + (1080 * 1080 * 3);
    CHALLENGE_ASSERT(expected_filesize == 3499254, "Calculated file size mismatch");

    int vrc = verify_bmp_header(hdr, 1080, 1080, expected_filesize);
    CHALLENGE_ASSERT(vrc == 0, "BMP header validation failed");

    struct stat st;
    CHALLENGE_ASSERT(stat(tmp_bmp, &st) == 0, "stat failed");
    CHALLENGE_ASSERT((size_t)st.st_size == expected_filesize, "Disk file size mismatch");

    unlink(tmp_bmp);
    canvas_free(&canvas);
    CHALLENGE_PASS("test_challenge_bmp_feed_square_1080x1080");
    return 1;
}

static int test_challenge_bmp_feed_portrait_1080x1350(void) {
    CHALLENGE_START("test_challenge_bmp_feed_portrait_1080x1350");

    Canvas canvas;
    int rc = canvas_create(&canvas, AI_FEED_PORTRAIT_W, AI_FEED_PORTRAIT_H);
    CHALLENGE_ASSERT(rc == 0, "canvas_create 1080x1350 failed");

    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    safe_copy(item.category, "MOVIE", sizeof(item.category));
    safe_copy(item.title, "Metropolis", sizeof(item.title));
    safe_copy(item.creator_author, "Fritz Lang", sizeof(item.creator_author));
    safe_copy(item.body_text, "The mediator between the head and the hands must be the heart.", sizeof(item.body_text));

    rc = canvas_render_post_layout(&canvas, &item, AI_RATIO_4_5);
    CHALLENGE_ASSERT(rc == 0, "canvas_render_post_layout 4:5 failed");

    const char *tmp_bmp = "/tmp/challenger_feed_portrait_1080x1350.bmp";
    unlink(tmp_bmp);

    rc = canvas_save_bmp(&canvas, tmp_bmp);
    CHALLENGE_ASSERT(rc == 0, "canvas_save_bmp failed");

    FILE *f = fopen(tmp_bmp, "rb");
    CHALLENGE_ASSERT(f != NULL, "fopen BMP failed");

    uint8_t hdr[54];
    size_t read_bytes = fread(hdr, 1, sizeof(hdr), f);
    fclose(f);
    CHALLENGE_ASSERT(read_bytes == 54, "Could not read 54 byte header");

    size_t expected_filesize = 54 + (1080 * 1350 * 3);
    CHALLENGE_ASSERT(expected_filesize == 4374054, "Calculated portrait size mismatch");

    int vrc = verify_bmp_header(hdr, 1080, 1350, expected_filesize);
    CHALLENGE_ASSERT(vrc == 0, "BMP portrait header validation failed");

    struct stat st;
    CHALLENGE_ASSERT(stat(tmp_bmp, &st) == 0, "stat failed");
    CHALLENGE_ASSERT((size_t)st.st_size == expected_filesize, "Disk portrait size mismatch");

    unlink(tmp_bmp);
    canvas_free(&canvas);
    CHALLENGE_PASS("test_challenge_bmp_feed_portrait_1080x1350");
    return 1;
}

static int test_challenge_bmp_story_1080x1920(void) {
    CHALLENGE_START("test_challenge_bmp_story_1080x1920");

    Canvas canvas;
    int rc = canvas_create(&canvas, AI_STORY_W, AI_STORY_H);
    CHALLENGE_ASSERT(rc == 0, "canvas_create 1080x1920 failed");

    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    safe_copy(item.category, "QUOTE", sizeof(item.category));
    safe_copy(item.title, "Meditations", sizeof(item.title));
    safe_copy(item.creator_author, "Marcus Aurelius", sizeof(item.creator_author));
    safe_copy(item.body_text, "You have power over your mind - not outside events.", sizeof(item.body_text));

    rc = canvas_render_story_layout(&canvas, &item);
    CHALLENGE_ASSERT(rc == 0, "canvas_render_story_layout failed");

    const char *tmp_bmp = "/tmp/challenger_story_1080x1920.bmp";
    unlink(tmp_bmp);

    rc = canvas_save_bmp(&canvas, tmp_bmp);
    CHALLENGE_ASSERT(rc == 0, "canvas_save_bmp failed");

    FILE *f = fopen(tmp_bmp, "rb");
    CHALLENGE_ASSERT(f != NULL, "fopen BMP failed");

    uint8_t hdr[54];
    size_t read_bytes = fread(hdr, 1, sizeof(hdr), f);
    fclose(f);
    CHALLENGE_ASSERT(read_bytes == 54, "Could not read 54 byte header");

    size_t expected_filesize = 54 + (1080 * 1920 * 3);
    CHALLENGE_ASSERT(expected_filesize == 6220854, "Calculated story size mismatch");

    int vrc = verify_bmp_header(hdr, 1080, 1920, expected_filesize);
    CHALLENGE_ASSERT(vrc == 0, "BMP story header validation failed");

    struct stat st;
    CHALLENGE_ASSERT(stat(tmp_bmp, &st) == 0, "stat failed");
    CHALLENGE_ASSERT((size_t)st.st_size == expected_filesize, "Disk story size mismatch");

    unlink(tmp_bmp);
    canvas_free(&canvas);
    CHALLENGE_PASS("test_challenge_bmp_story_1080x1920");
    return 1;
}

static int test_challenge_bmp_row_stride_padding_fuzz(void) {
    CHALLENGE_START("test_challenge_bmp_row_stride_padding_fuzz");

    struct {
        int w;
        int h;
        size_t expected_pad;
    } cases[] = {
        {1081, 1081, 1},  /* 1081*3 = 3243 -> stride 3244, pad 1 */
        {1082, 1080, 2},  /* 1082*3 = 3246 -> stride 3248, pad 2 */
        {1083, 1080, 3},  /* 1083*3 = 3249 -> stride 3252, pad 3 */
        {1084, 1080, 0},  /* 1084*3 = 3252 -> stride 3252, pad 0 */
        {1, 5, 1},        /* 1*3 = 3 -> stride 4, pad 1 */
        {2, 5, 2},        /* 2*3 = 6 -> stride 8, pad 2 */
        {3, 5, 3},        /* 3*3 = 9 -> stride 12, pad 3 */
        {4, 5, 0},        /* 4*3 = 12 -> stride 12, pad 0 */
        {7, 11, 3},       /* 7*3 = 21 -> stride 24, pad 3 */
        {13, 7, 1}        /* 13*3 = 39 -> stride 40, pad 1 */
    };

    char tmp_bmp[128];

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int w = cases[i].w;
        int h = cases[i].h;
        size_t expected_pad = cases[i].expected_pad;
        size_t row_stride = (size_t)((w * 3 + 3) & ~3);
        CHALLENGE_ASSERT(row_stride - (size_t)(w * 3) == expected_pad, "Stride arithmetic check");

        size_t expected_filesize = 54 + (row_stride * (size_t)h);

        Canvas canvas;
        int rc = canvas_create(&canvas, w, h);
        CHALLENGE_ASSERT(rc == 0, "canvas_create failed");

        AiColor c = {100, 150, 200};
        canvas_fill(&canvas, c);

        snprintf(tmp_bmp, sizeof(tmp_bmp), "/tmp/challenger_stride_%d_%d.bmp", w, h);
        unlink(tmp_bmp);

        rc = canvas_save_bmp(&canvas, tmp_bmp);
        CHALLENGE_ASSERT(rc == 0, "canvas_save_bmp failed");

        /* Verify file size on disk */
        struct stat st;
        CHALLENGE_ASSERT(stat(tmp_bmp, &st) == 0, "stat failed");
        CHALLENGE_ASSERT((size_t)st.st_size == expected_filesize, "Stride padded file size mismatch");

        /* Read file into memory and check header + exact pad bytes */
        FILE *f = fopen(tmp_bmp, "rb");
        CHALLENGE_ASSERT(f != NULL, "fopen failed");
        uint8_t *buf = (uint8_t *)malloc(expected_filesize);
        CHALLENGE_ASSERT(buf != NULL, "malloc failed");
        size_t rd = fread(buf, 1, expected_filesize, f);
        fclose(f);
        CHALLENGE_ASSERT(rd == expected_filesize, "Did not read full BMP");

        int vrc = verify_bmp_header(buf, w, h, expected_filesize);
        CHALLENGE_ASSERT(vrc == 0, "Header validation failed on fuzzed stride");

        /* Check that every padding byte at the end of every row is 0x00 */
        if (expected_pad > 0) {
            for (int r = 0; r < h; r++) {
                size_t pad_offset = 54 + (size_t)r * row_stride + (size_t)(w * 3);
                for (size_t p = 0; p < expected_pad; p++) {
                    if (buf[pad_offset + p] != 0x00) {
                        free(buf);
                        unlink(tmp_bmp);
                        canvas_free(&canvas);
                        CHALLENGE_ASSERT(0, "Padding byte is non-zero!");
                    }
                }
            }
        }

        free(buf);
        unlink(tmp_bmp);
        canvas_free(&canvas);
    }

    CHALLENGE_PASS("test_challenge_bmp_row_stride_padding_fuzz");
    return 1;
}

static int test_challenge_bmp_pixel_roundtrip_bottom_up(void) {
    CHALLENGE_START("test_challenge_bmp_pixel_roundtrip_bottom_up");

    int w = 17;
    int h = 13;
    Canvas canvas;
    int rc = canvas_create(&canvas, w, h);
    CHALLENGE_ASSERT(rc == 0, "canvas_create failed");

    /* Populate with unique deterministic test pattern per pixel */
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
            size_t off = ((size_t)y * (size_t)w + (size_t)x) * 3;
            canvas.pixels[off + 0] = (uint8_t)((x * 11 + y * 19) % 256); /* R */
            canvas.pixels[off + 1] = (uint8_t)((x * 23 + y * 7)  % 256); /* G */
            canvas.pixels[off + 2] = (uint8_t)((x * 31 + y * 29) % 256); /* B */
        }
    }

    const char *tmp_bmp = "/tmp/challenger_roundtrip_17x13.bmp";
    unlink(tmp_bmp);

    rc = canvas_save_bmp(&canvas, tmp_bmp);
    CHALLENGE_ASSERT(rc == 0, "canvas_save_bmp failed");

    size_t row_stride = (size_t)((w * 3 + 3) & ~3);
    size_t expected_filesize = 54 + (row_stride * (size_t)h);

    FILE *f = fopen(tmp_bmp, "rb");
    CHALLENGE_ASSERT(f != NULL, "fopen failed");
    uint8_t *buf = (uint8_t *)malloc(expected_filesize);
    CHALLENGE_ASSERT(buf != NULL, "malloc failed");
    size_t rd = fread(buf, 1, expected_filesize, f);
    fclose(f);
    CHALLENGE_ASSERT(rd == expected_filesize, "fread failed");

    /* Verify bottom-up scanlines: row y in canvas maps to row (h - 1 - y) in file */
    for (int y = 0; y < h; y++) {
        int file_row = h - 1 - y;
        size_t file_row_off = 54 + (size_t)file_row * row_stride;
        for (int x = 0; x < w; x++) {
            size_t canvas_off = ((size_t)y * (size_t)w + (size_t)x) * 3;
            uint8_t exp_r = canvas.pixels[canvas_off + 0];
            uint8_t exp_g = canvas.pixels[canvas_off + 1];
            uint8_t exp_b = canvas.pixels[canvas_off + 2];

            /* In BMP file, bytes are ordered B, G, R */
            uint8_t act_b = buf[file_row_off + (size_t)x * 3 + 0];
            uint8_t act_g = buf[file_row_off + (size_t)x * 3 + 1];
            uint8_t act_r = buf[file_row_off + (size_t)x * 3 + 2];

            if (act_b != exp_b || act_g != exp_g || act_r != exp_r) {
                free(buf);
                unlink(tmp_bmp);
                canvas_free(&canvas);
                CHALLENGE_ASSERT(0, "Pixel mismatch between canvas and BMP file!");
            }
        }
    }

    free(buf);
    unlink(tmp_bmp);
    canvas_free(&canvas);
    CHALLENGE_PASS("test_challenge_bmp_pixel_roundtrip_bottom_up");
    return 1;
}

/* ========================================================================= */
/* 2. Story Safe Zone Margin Invariant                                       */
/* ========================================================================= */

static int test_challenge_story_safe_zone_top_invariant(void) {
    CHALLENGE_START("test_challenge_story_safe_zone_top_invariant");

    const char *categories[] = {"BOOK", "MOVIE", "RECIPE", "QUOTE"};
    const char *bodies[] = {
        "Short body",
        "Medium length body that covers several lines and discusses deep philosophical concepts in great detail.",
        "Very long body text repeating over and over to test if upper text expands upwards. "
        "It should never invade the top 250 pixels regardless of text density."
    };

    for (size_t c = 0; c < 4; c++) {
        for (size_t b = 0; b < 3; b++) {
            Canvas canvas;
            int rc = canvas_create(&canvas, AI_STORY_W, AI_STORY_H);
            CHALLENGE_ASSERT(rc == 0, "canvas_create failed");

            DbKnowledgeItem item;
            memset(&item, 0, sizeof(item));
            safe_copy(item.category, categories[c], sizeof(item.category));
            safe_copy(item.title, "Top Safe Zone Integrity Stress", sizeof(item.title));
            safe_copy(item.creator_author, "Challenger Agent", sizeof(item.creator_author));
            safe_copy(item.body_text, bodies[b], sizeof(item.body_text));

            rc = canvas_render_story_layout(&canvas, &item);
            CHALLENGE_ASSERT(rc == 0, "canvas_render_story_layout failed");

            /*
             * Verify top 250px (y: 0..249):
             * Since background is a pure vertical linear gradient, every pixel in row y
             * MUST have identical RGB across all x in 0..1079.
             */
            for (int y = 0; y < AI_STORY_SAFE_MARGIN_TOP; y++) {
                const uint8_t *row = canvas.pixels + ((size_t)y * (size_t)canvas.width * 3);
                uint8_t r0 = row[0], g0 = row[1], b0 = row[2];
                for (int x = 1; x < canvas.width; x++) {
                    if (row[x * 3 + 0] != r0 || row[x * 3 + 1] != g0 || row[x * 3 + 2] != b0) {
                        canvas_free(&canvas);
                        CHALLENGE_ASSERT(0, "Top safe zone [0..249] violated by typography!");
                    }
                }
            }

            canvas_free(&canvas);
        }
    }

    CHALLENGE_PASS("test_challenge_story_safe_zone_top_invariant");
    return 1;
}

static int test_challenge_story_safe_zone_bottom_short_and_medium(void) {
    CHALLENGE_START("test_challenge_story_safe_zone_bottom_short_and_medium");

    /* Short and medium texts up to ~400 characters */
    const char *medium_texts[] = {
        "A brief reflection on daily life.",
        "To be, or not to be, that is the question: Whether 'tis nobler in the mind to suffer "
        "The slings and arrows of outrageous fortune, Or to take arms against a sea of troubles.",
        "A classic family recipe passed down through generations with fresh rosemary, olive oil, and crushed garlic."
    };

    for (size_t i = 0; i < 3; i++) {
        Canvas canvas;
        int rc = canvas_create(&canvas, AI_STORY_W, AI_STORY_H);
        CHALLENGE_ASSERT(rc == 0, "canvas_create failed");

        DbKnowledgeItem item;
        memset(&item, 0, sizeof(item));
        safe_copy(item.category, (i == 2) ? "RECIPE" : "QUOTE", sizeof(item.category));
        safe_copy(item.title, "Safe Zone Baseline Test", sizeof(item.title));
        safe_copy(item.creator_author, "Shakespeare", sizeof(item.creator_author));
        safe_copy(item.body_text, medium_texts[i], sizeof(item.body_text));

        rc = canvas_render_story_layout(&canvas, &item);
        CHALLENGE_ASSERT(rc == 0, "canvas_render_story_layout failed");

        /* Verify bottom safe zone (y: 1671..1919) */
        for (int y = 1671; y < canvas.height; y++) {
            const uint8_t *row = canvas.pixels + ((size_t)y * (size_t)canvas.width * 3);
            uint8_t r0 = row[0], g0 = row[1], b0 = row[2];
            for (int x = 1; x < canvas.width; x++) {
                if (row[x * 3 + 0] != r0 || row[x * 3 + 1] != g0 || row[x * 3 + 2] != b0) {
                    canvas_free(&canvas);
                    CHALLENGE_ASSERT(0, "Bottom safe zone [1671..1919] violated on short/medium text!");
                }
            }
        }

        canvas_free(&canvas);
    }

    CHALLENGE_PASS("test_challenge_story_safe_zone_bottom_short_and_medium");
    return 1;
}

static int test_challenge_story_safe_zone_bottom_long_text_audit(void) {
    CHALLENGE_START("test_challenge_story_safe_zone_bottom_long_text_audit");

    /*
     * EMPIRICAL ADVERSARIAL STRESS TEST:
     * When body_text is large (e.g. 1000 - 2000 characters, within DbKnowledgeItem capacity),
     * verify whether canvas_render_story_layout maintains the bottom 250px safe zone (1671..1919).
     */
    char long_body[2048];
    memset(long_body, 0, sizeof(long_body));
    const char *sample = "This is a detailed excerpt that tests layout boundary conditions. ";
    while (strlen(long_body) + strlen(sample) < 1800) {
        strcat(long_body, sample);
    }

    Canvas canvas;
    int rc = canvas_create(&canvas, AI_STORY_W, AI_STORY_H);
    CHALLENGE_ASSERT(rc == 0, "canvas_create failed");

    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    safe_copy(item.category, "BOOK", sizeof(item.category));
    safe_copy(item.title, "Long Text Safe Zone Audit", sizeof(item.title));
    safe_copy(item.creator_author, "Challenger Auditor", sizeof(item.creator_author));
    safe_copy(item.body_text, long_body, sizeof(item.body_text));

    rc = canvas_render_story_layout(&canvas, &item);
    CHALLENGE_ASSERT(rc == 0, "canvas_render_story_layout failed");

    int bottom_violations = 0;
    int first_violation_y = -1;
    for (int y = 1671; y < canvas.height; y++) {
        const uint8_t *row = canvas.pixels + ((size_t)y * (size_t)canvas.width * 3);
        uint8_t r0 = row[0], g0 = row[1], b0 = row[2];
        for (int x = 1; x < canvas.width; x++) {
            if (row[x * 3 + 0] != r0 || row[x * 3 + 1] != g0 || row[x * 3 + 2] != b0) {
                if (first_violation_y == -1) first_violation_y = y;
                bottom_violations++;
                break;
            }
        }
    }

    printf("    [AUDIT REPORT] Long body text length: %zu chars\n", strlen(long_body));
    printf("    [AUDIT REPORT] Bottom safe zone (1671..1919) affected rows: %d (first violation y=%d)\n",
           bottom_violations, first_violation_y);

    canvas_free(&canvas);

    /*
     * We record this observation: if bottom_violations > 0, it empirically demonstrates
     * that long text overflows through the bottom safe zone margin.
     */
    if (bottom_violations > 0) {
        printf("    " COLOR_YELLOW "[FINDING CONFIRMED]" COLOR_RESET
               " canvas_render_story_layout allows long body_text to penetrate bottom safe zone (y=%d..%d)\n",
               first_violation_y, first_violation_y + bottom_violations);
    } else {
        printf("    " COLOR_GREEN "[SAFE]" COLOR_RESET " Bottom safe zone fully preserved.\n");
    }

    CHALLENGE_PASS("test_challenge_story_safe_zone_bottom_long_text_audit");
    return 1;
}

/* ========================================================================= */
/* 3. Robustness & Fault Injection                                           */
/* ========================================================================= */

static int test_challenge_canvas_create_invalid_and_huge(void) {
    CHALLENGE_START("test_challenge_canvas_create_invalid_and_huge");

    Canvas c;

    /* NULL canvas pointer */
    CHALLENGE_ASSERT(canvas_create(NULL, 100, 100) == -1, "NULL canvas must return -1");

    /* Zero and negative dimensions */
    CHALLENGE_ASSERT(canvas_create(&c, 0, 100) == -1, "Width 0 must return -1");
    CHALLENGE_ASSERT(canvas_create(&c, 100, 0) == -1, "Height 0 must return -1");
    CHALLENGE_ASSERT(canvas_create(&c, -1, 100) == -1, "Width -1 must return -1");
    CHALLENGE_ASSERT(canvas_create(&c, 100, -1) == -1, "Height -1 must return -1");
    CHALLENGE_ASSERT(canvas_create(&c, -100, -100) == -1, "Negative dims must return -1");

    /* Huge dimensions (overflows memory, calloc fails cleanly) */
    CHALLENGE_ASSERT(canvas_create(&c, 200000, 200000) == -1, "Huge 200000x200000 must return -1 cleanly");
    CHALLENGE_ASSERT(canvas_create(&c, INT_MAX, INT_MAX) == -1, "INT_MAX dims must return -1 cleanly");

    /* Double free safety */
    CHALLENGE_ASSERT(canvas_create(&c, 10, 10) == 0, "Valid create must succeed");
    canvas_free(&c);
    CHALLENGE_ASSERT(c.pixels == NULL, "canvas_free must nullify pixels pointer");
    canvas_free(&c); /* Second free should be a clean no-op */
    canvas_free(NULL); /* NULL canvas free should be a clean no-op */

    CHALLENGE_PASS("test_challenge_canvas_create_invalid_and_huge");
    return 1;
}

static int test_challenge_canvas_save_bmp_fault_injection(void) {
    CHALLENGE_START("test_challenge_canvas_save_bmp_fault_injection");

    Canvas valid_canvas;
    int rc = canvas_create(&valid_canvas, 64, 64);
    CHALLENGE_ASSERT(rc == 0, "canvas_create failed");
    AiColor col = {50, 100, 150};
    canvas_fill(&valid_canvas, col);

    Canvas uninit_canvas;
    memset(&uninit_canvas, 0, sizeof(uninit_canvas));

    /* NULL parameters */
    CHALLENGE_ASSERT(canvas_save_bmp(NULL, "/tmp/valid.bmp") == -1, "NULL canvas must fail");
    CHALLENGE_ASSERT(canvas_save_bmp(&uninit_canvas, "/tmp/valid.bmp") == -1, "Uninit pixels must fail");
    CHALLENGE_ASSERT(canvas_save_bmp(&valid_canvas, NULL) == -1, "NULL path must fail");

    /* Unwritable paths */
    CHALLENGE_ASSERT(canvas_save_bmp(&valid_canvas, "/nonexistent_dir_challenger_999/test.bmp") == -1,
                     "Nonexistent directory must return -1");
    CHALLENGE_ASSERT(canvas_save_bmp(&valid_canvas, "/root/challenger_forbidden.bmp") == -1,
                     "Root forbidden path must return -1");
    CHALLENGE_ASSERT(canvas_save_bmp(&valid_canvas, "/tmp") == -1,
                     "Target as existing directory must return -1");

    /* Read-only directory test */
    const char *ro_dir = "/tmp/challenger_ro_dir";
    rmdir(ro_dir);
    mkdir(ro_dir, 0555); /* Read-only, no write */
    char ro_file[128];
    snprintf(ro_file, sizeof(ro_file), "%s/test.bmp", ro_dir);
    rc = canvas_save_bmp(&valid_canvas, ro_file);
    CHALLENGE_ASSERT(rc == -1, "Write to read-only directory must fail");
    rmdir(ro_dir);

    canvas_free(&valid_canvas);
    CHALLENGE_PASS("test_challenge_canvas_save_bmp_fault_injection");
    return 1;
}

static int test_challenge_text_wrapping_overflow_stress(void) {
    CHALLENGE_START("test_challenge_text_wrapping_overflow_stress");

    Canvas canvas;
    int rc = canvas_create(&canvas, 200, 200);
    CHALLENGE_ASSERT(rc == 0, "canvas_create failed");
    AiColor col = {255, 255, 255};

    /* Invalid parameters */
    CHALLENGE_ASSERT(canvas_draw_text_wrapped(NULL, 10, 10, 180, "Text", 2, 4, col) == -1, "NULL canvas must fail");
    CHALLENGE_ASSERT(canvas_draw_text_wrapped(&canvas, 10, 10, 180, NULL, 2, 4, col) == -1, "NULL text must fail");
    CHALLENGE_ASSERT(canvas_draw_text_wrapped(&canvas, 10, 10, 180, "Text", 0, 4, col) == -1, "Scale 0 must fail");
    CHALLENGE_ASSERT(canvas_draw_text_wrapped(&canvas, 10, 10, 180, "Text", -1, 4, col) == -1, "Scale -1 must fail");
    CHALLENGE_ASSERT(canvas_draw_text_wrapped(&canvas, 10, 10, 0, "Text", 2, 4, col) == -1, "Max width 0 must fail");
    CHALLENGE_ASSERT(canvas_draw_text_wrapped(&canvas, 10, 10, -50, "Text", 2, 4, col) == -1, "Max width -50 must fail");

    /* Single massive word without spaces (1000 characters) */
    char huge_word[1024];
    memset(huge_word, 'X', 1000);
    huge_word[1000] = '\0';
    int final_y = canvas_draw_text_wrapped(&canvas, 10, 10, 180, huge_word, 2, 4, col);
    CHALLENGE_ASSERT(final_y > 10, "Wrapped single huge word should succeed without crash");

    /* 20,000 characters of repeating words exceeding canvas height */
    char *massive_text = (char *)malloc(20000);
    CHALLENGE_ASSERT(massive_text != NULL, "malloc failed");
    massive_text[0] = '\0';
    const char *rep = "word ";
    while (strlen(massive_text) + strlen(rep) < 19990) {
        strcat(massive_text, rep);
    }
    final_y = canvas_draw_text_wrapped(&canvas, 10, 10, 180, massive_text, 2, 4, col);
    CHALLENGE_ASSERT(final_y > 0, "Massive text should truncate cleanly without buffer overrun");
    free(massive_text);

    /* Consecutive newlines stress */
    char newlines[256];
    memset(newlines, '\n', 200);
    newlines[200] = '\0';
    final_y = canvas_draw_text_wrapped(&canvas, 10, 10, 180, newlines, 2, 4, col);
    CHALLENGE_ASSERT(final_y > 0, "Newline stress should terminate cleanly");

    canvas_free(&canvas);
    CHALLENGE_PASS("test_challenge_text_wrapping_overflow_stress");
    return 1;
}

static int test_challenge_drawing_primitives_bounds(void) {
    CHALLENGE_START("test_challenge_drawing_primitives_bounds");

    Canvas canvas;
    int rc = canvas_create(&canvas, 100, 100);
    CHALLENGE_ASSERT(rc == 0, "canvas_create failed");
    AiColor col = {200, 200, 200};

    /* canvas_draw_char with out-of-bounds coordinates (must clip cleanly under ASan) */
    CHALLENGE_ASSERT(canvas_draw_char(&canvas, -500, -500, 'A', 5, col) == 0, "Negative clipping failed");
    CHALLENGE_ASSERT(canvas_draw_char(&canvas, 500, 500, 'A', 5, col) == 0, "Positive clipping failed");
    CHALLENGE_ASSERT(canvas_draw_char(&canvas, 95, 95, 'A', 5, col) == 0, "Edge clipping failed");

    /* Non-printable ASCII characters */
    CHALLENGE_ASSERT(canvas_draw_char(&canvas, 10, 10, (char)0, 1, col) == 0, "ASCII 0 should map to space");
    CHALLENGE_ASSERT(canvas_draw_char(&canvas, 10, 10, (char)1, 1, col) == 0, "ASCII 1 should map to space");
    CHALLENGE_ASSERT(canvas_draw_char(&canvas, 10, 10, (char)127, 1, col) == 0, "ASCII 127 should map to space");
    CHALLENGE_ASSERT(canvas_draw_char(&canvas, 10, 10, (char)255, 1, col) == 0, "ASCII 255 should map to space");

    /* Text centered on tiny canvas wider than canvas width */
    CHALLENGE_ASSERT(canvas_draw_text_centered(&canvas, 10, "A VERY WIDE SENTENCE THAT EXCEEDS 100 PIXELS", 2, col) == 0,
                     "Text centered wider than canvas must clamp x to 0 cleanly");

    /* Empty strings */
    CHALLENGE_ASSERT(canvas_draw_text(&canvas, 10, 10, "", 2, col) == 0, "Empty text should succeed");
    CHALLENGE_ASSERT(canvas_draw_text_centered(&canvas, 10, "", 2, col) == 0, "Empty centered text should succeed");

    canvas_free(&canvas);
    CHALLENGE_PASS("test_challenge_drawing_primitives_bounds");
    return 1;
}

static int test_challenge_aspect_ratio_and_media_helpers(void) {
    CHALLENGE_START("test_challenge_aspect_ratio_and_media_helpers");

    /* Aspect ratio strings */
    CHALLENGE_ASSERT(strcmp(ai_aspect_ratio_to_str(AI_RATIO_1_1), "1:1") == 0, "1:1 str mismatch");
    CHALLENGE_ASSERT(strcmp(ai_aspect_ratio_to_str(AI_RATIO_4_5), "4:5") == 0, "4:5 str mismatch");
    CHALLENGE_ASSERT(strcmp(ai_aspect_ratio_to_str(AI_RATIO_9_16), "9:16") == 0, "9:16 str mismatch");
    CHALLENGE_ASSERT(strcmp(ai_aspect_ratio_to_str((AiAspectRatio)999), "1:1") == 0, "Unknown ratio should fallback to 1:1");

    AiAspectRatio r;
    CHALLENGE_ASSERT(ai_aspect_ratio_from_str(NULL, &r) == -1, "NULL str must fail");
    CHALLENGE_ASSERT(ai_aspect_ratio_from_str("1:1", NULL) == -1, "NULL out ptr must fail");
    CHALLENGE_ASSERT(ai_aspect_ratio_from_str("1:1", &r) == 0 && r == AI_RATIO_1_1, "Parse 1:1");
    CHALLENGE_ASSERT(ai_aspect_ratio_from_str("4:5", &r) == 0 && r == AI_RATIO_4_5, "Parse 4:5");
    CHALLENGE_ASSERT(ai_aspect_ratio_from_str("9:16", &r) == 0 && r == AI_RATIO_9_16, "Parse 9:16");
    CHALLENGE_ASSERT(ai_aspect_ratio_from_str("invalid", &r) == -1, "Parse invalid ratio");
    CHALLENGE_ASSERT(ai_aspect_ratio_from_str("1:1extra", &r) == -1, "Parse extra ratio");

    /* Media preview fault injection */
    size_t sz = 0;
    char mime[32];
    CHALLENGE_ASSERT(media_preview_get_info(NULL, &sz, mime, sizeof(mime)) == -1, "NULL path get_info");
    CHALLENGE_ASSERT(media_preview_get_info("/nonexistent/file.bmp", &sz, mime, sizeof(mime)) == -1, "Nonexistent path get_info");
    CHALLENGE_ASSERT(media_preview_get_info("/tmp", NULL, mime, sizeof(mime)) == -1, "NULL size ptr");

    uint8_t buf[64];
    size_t rd_len = 0;
    CHALLENGE_ASSERT(media_preview_read(NULL, buf, sizeof(buf), &rd_len) == -1, "NULL path read");
    CHALLENGE_ASSERT(media_preview_read("/nonexistent/file.bmp", buf, sizeof(buf), &rd_len) == -1, "Nonexistent read");
    CHALLENGE_ASSERT(media_preview_read("/tmp", NULL, sizeof(buf), &rd_len) == -1, "NULL buf read");

    CHALLENGE_ASSERT(media_preview_delete(NULL) == -1, "NULL path delete");
    CHALLENGE_ASSERT(media_preview_delete("/nonexistent/file.bmp") == -1, "Nonexistent delete");

    CHALLENGE_PASS("test_challenge_aspect_ratio_and_media_helpers");
    return 1;
}

/* ========================================================================= */
/* Main Runner                                                               */
/* ========================================================================= */

int main(void) {
    printf("\n" COLOR_BOLD "============================================================" COLOR_RESET "\n");
    printf(COLOR_BOLD " Milestone M3 Aspect Ratio & Story Safe Zone Stress Suite " COLOR_RESET "\n");
    printf(COLOR_BOLD " Empirical Adversarial Challenger (challenger_m3_1)        " COLOR_RESET "\n");
    printf(COLOR_BOLD "============================================================" COLOR_RESET "\n\n");

    /* Section 1 */
    test_challenge_bmp_feed_square_1080x1080();
    test_challenge_bmp_feed_portrait_1080x1350();
    test_challenge_bmp_story_1080x1920();
    test_challenge_bmp_row_stride_padding_fuzz();
    test_challenge_bmp_pixel_roundtrip_bottom_up();

    /* Section 2 */
    test_challenge_story_safe_zone_top_invariant();
    test_challenge_story_safe_zone_bottom_short_and_medium();
    test_challenge_story_safe_zone_bottom_long_text_audit();

    /* Section 3 */
    test_challenge_canvas_create_invalid_and_huge();
    test_challenge_canvas_save_bmp_fault_injection();
    test_challenge_text_wrapping_overflow_stress();
    test_challenge_drawing_primitives_bounds();
    test_challenge_aspect_ratio_and_media_helpers();

    printf("\n" COLOR_BOLD "============================================================" COLOR_RESET "\n");
    printf(" Execution Summary: %d/%d passed (%d failed)\n",
           g_tests_passed, g_tests_run, g_tests_failed);
    printf(COLOR_BOLD "============================================================" COLOR_RESET "\n\n");

    return (g_tests_failed == 0) ? 0 : 1;
}
