/**
 * @file test_m3_ai.c
 * @brief Comprehensive Unit Test Suite for Milestone M3 (Features 22–27).
 *
 * Implements 25 rigorous unit and integration tests covering:
 * - Feature 22: Concept & caption prompt synthesizer from knowledge items
 * - Feature 23: Native HTTP AI REST client (Gemini & OpenAI) with backoff
 * - Feature 24: Feed post visual synthesizer (1:1 and 4:5 aspect ratios)
 * - Feature 25: Story visual synthesizer (9:16 aspect ratio & 250px safe margins)
 * - Feature 26: Pure C procedural canvas software rasterizer (BMP, gradients, typography)
 * - Feature 27: Asset storage & SQLite draft FSM (state = PENDING_APPROVAL)
 * - Full M3 End-to-End Pipeline Integration
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>
#include <time.h>
#include <sys/stat.h>

#include "config.h"
#include "db.h"
#include "ai_generator.h"
#include "mock_external_apis.h"

/* Test runner state */
static int g_tests_run = 0;
static int g_tests_passed = 0;

#define TEST_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "  [FAIL] %s:%d: Assertion failed: %s (%s)\n", __FILE__, __LINE__, #cond, msg); \
        return 0; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    printf("  [RUN]  %s\n", #fn); \
    g_tests_run++; \
    if (fn()) { \
        printf("  [PASS] %s\n", #fn); \
        g_tests_passed++; \
    } else { \
        printf("  [FAIL] %s\n", #fn); \
    } \
} while (0)

/* Global mock server and config */
static MockServer *g_mock_server = NULL;
static int g_mock_port = 0;
static AppConfig g_cfg;

/* Helper: safe bounded string copy */
static void safe_copy(char *dst, const char *src, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) len = dst_cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* ========================================================================= */
/* Feature 22: Concept & Caption Prompt Synthesizer Tests                    */
/* ========================================================================= */

static int test_ai_prompt_build_book(void) {
    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    item.id = 101;
    safe_copy(item.category, "BOOK", sizeof(item.category));
    safe_copy(item.title, "Frankenstein", sizeof(item.title));
    safe_copy(item.creator_author, "Mary Shelley", sizeof(item.creator_author));
    safe_copy(item.body_text, "A timeless classic exploring ambition and humanity.", sizeof(item.body_text));

    char prompt[AI_MAX_PROMPT_LEN];
    int rc = ai_prompt_build(&item, AI_RATIO_1_1, "Emphasize gothic aesthetic", prompt, sizeof(prompt));
    TEST_ASSERT(rc == 0, "ai_prompt_build returned error");
    TEST_ASSERT(strstr(prompt, "Frankenstein") != NULL, "Prompt missing title");
    TEST_ASSERT(strstr(prompt, "Mary Shelley") != NULL, "Prompt missing author");
    TEST_ASSERT(strstr(prompt, "FEED_POST") != NULL, "Prompt missing FEED_POST media_type");
    TEST_ASSERT(strstr(prompt, "1:1") != NULL, "Prompt missing 1:1 aspect ratio");
    TEST_ASSERT(strstr(prompt, "Emphasize gothic aesthetic") != NULL, "Prompt missing extra instructions");
    TEST_ASSERT(strstr(prompt, "OUTPUT STRICT JSON ONLY") != NULL, "Prompt missing output format specification");
    return 1;
}

static int test_ai_prompt_build_movie(void) {
    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    item.id = 102;
    safe_copy(item.category, "MOVIE", sizeof(item.category));
    safe_copy(item.title, "Inception", sizeof(item.title));
    safe_copy(item.creator_author, "Christopher Nolan", sizeof(item.creator_author));
    safe_copy(item.body_text, "A mind-bending heist within dreams.", sizeof(item.body_text));

    char prompt[AI_MAX_PROMPT_LEN];
    int rc = ai_prompt_build(&item, AI_RATIO_9_16, NULL, prompt, sizeof(prompt));
    TEST_ASSERT(rc == 0, "ai_prompt_build failed");
    TEST_ASSERT(strstr(prompt, "Inception") != NULL, "Missing title");
    TEST_ASSERT(strstr(prompt, "Christopher Nolan") != NULL, "Missing author");
    TEST_ASSERT(strstr(prompt, "STORY") != NULL, "Should be STORY for 9:16");
    TEST_ASSERT(strstr(prompt, "9:16") != NULL, "Missing 9:16");
    return 1;
}

static int test_ai_prompt_build_recipe(void) {
    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    item.id = 103;
    safe_copy(item.category, "RECIPE", sizeof(item.category));
    safe_copy(item.title, "Grandma's Classic Lasagna", sizeof(item.title));
    safe_copy(item.creator_author, "Family Archive", sizeof(item.creator_author));

    char prompt[AI_MAX_PROMPT_LEN];
    int rc = ai_prompt_build(&item, AI_RATIO_4_5, NULL, prompt, sizeof(prompt));
    TEST_ASSERT(rc == 0, "ai_prompt_build failed");
    TEST_ASSERT(strstr(prompt, "Grandma's Classic Lasagna") != NULL, "Missing title");
    TEST_ASSERT(strstr(prompt, "4:5") != NULL, "Missing 4:5 ratio");
    TEST_ASSERT(strstr(prompt, "FEED_POST") != NULL, "Should be FEED_POST");
    return 1;
}

static int test_ai_prompt_build_quote(void) {
    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    item.id = 104;
    safe_copy(item.category, "QUOTE", sizeof(item.category));
    safe_copy(item.title, "The only thing we have to fear is fear itself.", sizeof(item.title));
    safe_copy(item.creator_author, "Franklin D. Roosevelt", sizeof(item.creator_author));

    char prompt[AI_MAX_PROMPT_LEN];
    int rc = ai_prompt_build(&item, AI_RATIO_1_1, NULL, prompt, sizeof(prompt));
    TEST_ASSERT(rc == 0, "ai_prompt_build failed");
    TEST_ASSERT(strstr(prompt, "fear itself") != NULL, "Missing quote text");
    TEST_ASSERT(strstr(prompt, "Franklin D. Roosevelt") != NULL, "Missing creator");
    return 1;
}

static int test_ai_prompt_hashtag_count(void) {
    int count = 0;

    /* Valid 5 tags */
    const char *tags5 = "#tag1 #tag2 #tag3 #tag4 #tag5";
    TEST_ASSERT(ai_validate_hashtags(tags5, &count) == 0, "5 hashtags should be valid");
    TEST_ASSERT(count == 5, "Count should be 5");

    /* Valid 10 tags */
    const char *tags10 = "#one #two #three #four #five #six #seven #eight #nine #ten";
    TEST_ASSERT(ai_validate_hashtags(tags10, &count) == 0, "10 hashtags should be valid");
    TEST_ASSERT(count == 10, "Count should be 10");

    /* Valid 15 tags */
    const char *tags15 = "#t1 #t2 #t3 #t4 #t5 #t6 #t7 #t8 #t9 #t10 #t11 #t12 #t13 #t14 #t15";
    TEST_ASSERT(ai_validate_hashtags(tags15, &count) == 0, "15 hashtags should be valid");
    TEST_ASSERT(count == 15, "Count should be 15");

    /* Invalid < 5 tags */
    const char *tags4 = "#one #two #three #four";
    TEST_ASSERT(ai_validate_hashtags(tags4, &count) == -1, "4 hashtags should fail");
    TEST_ASSERT(count == 4, "Count should be 4");

    /* Invalid > 15 tags */
    const char *tags16 = "#t1 #t2 #t3 #t4 #t5 #t6 #t7 #t8 #t9 #t10 #t11 #t12 #t13 #t14 #t15 #t16";
    TEST_ASSERT(ai_validate_hashtags(tags16, &count) == -1, "16 hashtags should fail");

    /* Invalid: token not starting with '#' */
    const char *tags_notag = "notag #tag2 #tag3 #tag4 #tag5";
    TEST_ASSERT(ai_validate_hashtags(tags_notag, &count) == -1, "Missing # should fail");

    /* Invalid: empty # */
    const char *tags_empty = "# #tag2 #tag3 #tag4 #tag5";
    TEST_ASSERT(ai_validate_hashtags(tags_empty, &count) == -1, "Bare # should fail");

    /* Invalid: duplicate ## inside tag */
    const char *tags_dup = "#tag1 #tag2##extra #tag3 #tag4 #tag5";
    TEST_ASSERT(ai_validate_hashtags(tags_dup, &count) == -1, "Double # should fail");

    /* Invalid: NULL and empty */
    TEST_ASSERT(ai_validate_hashtags(NULL, &count) == -1, "NULL should fail");
    TEST_ASSERT(ai_validate_hashtags("", &count) == -1, "Empty string should fail");

    return 1;
}

static int test_ai_prompt_json_parser_clean(void) {
    const char *json_raw =
        "{\n"
        "  \"media_type\": \"FEED_POST\",\n"
        "  \"aspect_ratio\": \"1:1\",\n"
        "  \"caption\": \"A journey through classic literature with Mary Shelley's timeless masterpiece.\",\n"
        "  \"hook\": \"Looking for your next great read?\",\n"
        "  \"call_to_action\": \"Save this post and share your thoughts below!\",\n"
        "  \"hashtags\": [\"#classicbooks\", \"#literature\", \"#readingcommunity\", \"#familyreads\", \"#booklover\"],\n"
        "  \"image_prompt\": \"Candlelit library desk with open leather-bound book\",\n"
        "  \"overlay_text\": \"Frankenstein\"\n"
        "}";

    AiPromptResult res;
    int rc = ai_prompt_parse_json(json_raw, &res);
    TEST_ASSERT(rc == 0, "ai_prompt_parse_json failed on clean JSON");
    TEST_ASSERT(strcmp(res.media_type, "FEED_POST") == 0, "Mismatched media_type");
    TEST_ASSERT(strcmp(res.aspect_ratio, "1:1") == 0, "Mismatched aspect_ratio");
    TEST_ASSERT(strstr(res.caption, "Mary Shelley") != NULL, "Mismatched caption");
    TEST_ASSERT(strstr(res.hook, "Looking for your next great read") != NULL, "Mismatched hook");
    TEST_ASSERT(strstr(res.call_to_action, "Save this post") != NULL, "Mismatched call_to_action");
    TEST_ASSERT(res.hashtag_count == 5, "Hashtag count should be 5");
    TEST_ASSERT(strstr(res.hashtags, "#classicbooks") != NULL, "Hashtags missing #classicbooks");
    TEST_ASSERT(strcmp(res.overlay_text, "Frankenstein") == 0, "Mismatched overlay_text");
    return 1;
}

static int test_ai_prompt_json_parser_fenced_and_escaped(void) {
    const char *json_fenced =
        "```json\n"
        "{\n"
        "  \"media_type\": \"STORY\",\n"
        "  \"aspect_ratio\": \"9:16\",\n"
        "  \"caption\": \"Movie spotlight on Inception:\\n\\\"Dreams feel real while we're in them.\\\"\",\n"
        "  \"hook\": \"A mind-bending cinematic masterpiece!\",\n"
        "  \"call_to_action\": \"Swipe up for the discussion!\",\n"
        "  \"hashtags\": [\"#movienight\", \"#cinema\"],\n"
        "  \"image_prompt\": \"Architectural dreamscape with gravity-defying perspective\",\n"
        "  \"overlay_text\": \"Inception\"\n"
        "}\n"
        "```";

    AiPromptResult res;
    int rc = ai_prompt_parse_json(json_fenced, &res);
    TEST_ASSERT(rc == 0, "ai_prompt_parse_json failed on code-fenced JSON");
    TEST_ASSERT(strcmp(res.media_type, "STORY") == 0, "Should handle fenced STORY");
    TEST_ASSERT(strcmp(res.aspect_ratio, "9:16") == 0, "Should handle fenced 9:16");
    TEST_ASSERT(strstr(res.caption, "Dreams feel real") != NULL, "Should handle unescaping in caption");
    /* The input had only 2 hashtags, so the parser must auto-enrich to at least 5 */
    TEST_ASSERT(res.hashtag_count >= 5 && res.hashtag_count <= 15, "Parser should auto-enrich to 5-15 hashtags");
    TEST_ASSERT(strstr(res.hashtags, "#movienight") != NULL, "Original tag preserved");
    return 1;
}

static int test_ai_aspect_ratio_conversions(void) {
    TEST_ASSERT(strcmp(ai_aspect_ratio_to_str(AI_RATIO_1_1), "1:1") == 0, "1:1 str mismatch");
    TEST_ASSERT(strcmp(ai_aspect_ratio_to_str(AI_RATIO_4_5), "4:5") == 0, "4:5 str mismatch");
    TEST_ASSERT(strcmp(ai_aspect_ratio_to_str(AI_RATIO_9_16), "9:16") == 0, "9:16 str mismatch");

    AiAspectRatio r;
    TEST_ASSERT(ai_aspect_ratio_from_str("1:1", &r) == 0 && r == AI_RATIO_1_1, "from 1:1");
    TEST_ASSERT(ai_aspect_ratio_from_str("4:5", &r) == 0 && r == AI_RATIO_4_5, "from 4:5");
    TEST_ASSERT(ai_aspect_ratio_from_str("9:16", &r) == 0 && r == AI_RATIO_9_16, "from 9:16");
    TEST_ASSERT(ai_aspect_ratio_from_str("16:9", &r) != 0, "invalid ratio must fail");
    return 1;
}

/* ========================================================================= */
/* Feature 23: Native HTTP AI REST Client Tests                              */
/* ========================================================================= */

static int test_ai_client_init_and_cleanup(void) {
    AiClient client;
    int rc = ai_client_init(&client, &g_cfg);
    TEST_ASSERT(rc == 0, "ai_client_init failed");
    TEST_ASSERT(client.mock_mode == 1, "mock_mode should be 1 with mock cfg");
    TEST_ASSERT(client.mock_port == g_mock_port, "mock_port should match");
    TEST_ASSERT(client.max_retries == 3, "default max_retries should be 3");

    rc = ai_client_cleanup(&client);
    TEST_ASSERT(rc == 0, "ai_client_cleanup failed");
    TEST_ASSERT(client.mock_port == 0, "cleaned up port should be 0");
    return 1;
}

static int test_ai_gemini_client_mock_query(void) {
    AiClient client;
    ai_client_init(&client, &g_cfg);

    char out_json[AI_MAX_CAPTION_LEN * 2];
    int rc = ai_query_text(&client, "Generate concept for Frankenstein", out_json, sizeof(out_json));
    TEST_ASSERT(rc == 0, "ai_query_text to mock Gemini endpoint failed");
    TEST_ASSERT(strlen(out_json) > 0, "Response JSON is empty");
    TEST_ASSERT(strstr(out_json, "FEED_POST") != NULL, "Response missing FEED_POST");

    AiPromptResult res;
    rc = ai_prompt_parse_json(out_json, &res);
    TEST_ASSERT(rc == 0, "Failed to parse mock Gemini response");
    TEST_ASSERT(res.hashtag_count >= 5, "Mock response must contain at least 5 hashtags");

    ai_client_cleanup(&client);
    return 1;
}

static int test_ai_openai_chat_mock_query(void) {
    AiClient client;
    ai_client_init(&client, &g_cfg);
    safe_copy(client.gemini_model, "chat/completions", sizeof(client.gemini_model));

    char out_json[AI_MAX_CAPTION_LEN * 2];
    int rc = ai_query_text(&client, "Generate concept via chat completions", out_json, sizeof(out_json));
    TEST_ASSERT(rc == 0, "ai_query_text to mock OpenAI chat completions failed");
    TEST_ASSERT(strstr(out_json, "FEED_POST") != NULL, "Response missing FEED_POST");

    AiPromptResult res;
    rc = ai_prompt_parse_json(out_json, &res);
    TEST_ASSERT(rc == 0, "Failed to parse OpenAI chat response");
    TEST_ASSERT(res.hashtag_count >= 5, "Must have >= 5 hashtags");

    ai_client_cleanup(&client);
    return 1;
}

static int test_ai_openai_image_mock_query(void) {
    AiClient client;
    ai_client_init(&client, &g_cfg);

    char image_out[512];
    int rc = ai_query_image(&client, "Vintage candlelit desk", AI_RATIO_1_1, image_out, sizeof(image_out));
    TEST_ASSERT(rc == 0, "ai_query_image failed");
    TEST_ASSERT(strlen(image_out) > 0, "Returned image payload is empty");
    TEST_ASSERT(strstr(image_out, "http://") != NULL || strstr(image_out, "mock_b64") != NULL,
                "Should return valid URL or base64 mock string");

    ai_client_cleanup(&client);
    return 1;
}

static int test_ai_client_exponential_backoff(void) {
    AiClient client;
    ai_client_init(&client, &g_cfg);
    client.max_retries = 2;
    client.initial_backoff_ms = 1; /* Minimal delay for fast test */
    client.max_backoff_ms = 5;

    /* Query an endpoint that triggers HTTP 429 */
    safe_copy(client.gemini_model, "simulate_error_429", sizeof(client.gemini_model));

    char out_json[512];
    int rc = ai_query_text(&client, "Trigger backoff", out_json, sizeof(out_json));
    TEST_ASSERT(rc != 0, "Querying 429 endpoint should fail after retries");

    ai_client_cleanup(&client);
    return 1;
}

static int test_ai_client_offline_mock_fallback(void) {
    DbKnowledgeItem book_item;
    memset(&book_item, 0, sizeof(book_item));
    safe_copy(book_item.category, "BOOK", sizeof(book_item.category));
    safe_copy(book_item.title, "Pride and Prejudice", sizeof(book_item.title));
    safe_copy(book_item.creator_author, "Jane Austen", sizeof(book_item.creator_author));

    AiPromptResult book_res;
    int rc = ai_prompt_synthesize_local(&book_item, AI_RATIO_1_1, &book_res);
    TEST_ASSERT(rc == 0, "Local synthesis for BOOK failed");
    TEST_ASSERT(strlen(book_res.hook) > 0 && strlen(book_res.hook) < 125, "Hook must be <125 chars");
    TEST_ASSERT(book_res.hashtag_count >= 5 && book_res.hashtag_count <= 15, "Hashtags must be 5-15");
    TEST_ASSERT(strstr(book_res.caption, "Pride and Prejudice") != NULL, "Caption missing title");

    /* Test MOVIE category */
    DbKnowledgeItem movie_item;
    memset(&movie_item, 0, sizeof(movie_item));
    safe_copy(movie_item.category, "MOVIE", sizeof(movie_item.category));
    safe_copy(movie_item.title, "Interstellar", sizeof(movie_item.title));
    safe_copy(movie_item.creator_author, "Christopher Nolan", sizeof(movie_item.creator_author));

    AiPromptResult movie_res;
    rc = ai_prompt_synthesize_local(&movie_item, AI_RATIO_9_16, &movie_res);
    TEST_ASSERT(rc == 0, "Local synthesis for MOVIE failed");
    TEST_ASSERT(strcmp(movie_res.media_type, "STORY") == 0, "Story media type");
    TEST_ASSERT(movie_res.hashtag_count >= 5, "Movie hashtags >= 5");

    /* Test RECIPE category */
    DbKnowledgeItem recipe_item;
    memset(&recipe_item, 0, sizeof(recipe_item));
    safe_copy(recipe_item.category, "RECIPE", sizeof(recipe_item.category));
    safe_copy(recipe_item.title, "Homemade Sourdough Bread", sizeof(recipe_item.title));

    AiPromptResult recipe_res;
    rc = ai_prompt_synthesize_local(&recipe_item, AI_RATIO_4_5, &recipe_res);
    TEST_ASSERT(rc == 0, "Local synthesis for RECIPE failed");
    TEST_ASSERT(strcmp(recipe_res.aspect_ratio, "4:5") == 0, "Recipe 4:5 ratio");
    TEST_ASSERT(recipe_res.hashtag_count >= 5, "Recipe hashtags >= 5");

    /* Test QUOTE category */
    DbKnowledgeItem quote_item;
    memset(&quote_item, 0, sizeof(quote_item));
    safe_copy(quote_item.category, "QUOTE", sizeof(quote_item.category));
    safe_copy(quote_item.title, "Be the change that you wish to see in the world.", sizeof(quote_item.title));
    safe_copy(quote_item.creator_author, "Mahatma Gandhi", sizeof(quote_item.creator_author));

    AiPromptResult quote_res;
    rc = ai_prompt_synthesize_local(&quote_item, AI_RATIO_1_1, &quote_res);
    TEST_ASSERT(rc == 0, "Local synthesis for QUOTE failed");
    TEST_ASSERT(quote_res.hashtag_count >= 5, "Quote hashtags >= 5");

    return 1;
}

/* ========================================================================= */
/* Feature 26: Pure C Procedural Canvas Software Rasterizer Tests            */
/* ========================================================================= */

static int test_canvas_create_and_fill(void) {
    Canvas canvas;
    int rc = canvas_create(&canvas, 100, 100);
    TEST_ASSERT(rc == 0, "canvas_create failed");
    TEST_ASSERT(canvas.width == 100 && canvas.height == 100, "Dimension mismatch");
    TEST_ASSERT(canvas.buffer_size == 100 * 100 * 3, "Buffer size mismatch");
    TEST_ASSERT(canvas.pixels != NULL, "Pixels buffer is NULL");

    AiColor col = {120, 130, 140};
    rc = canvas_fill(&canvas, col);
    TEST_ASSERT(rc == 0, "canvas_fill failed");

    /* Verify first pixel */
    TEST_ASSERT(canvas.pixels[0] == 120 && canvas.pixels[1] == 130 && canvas.pixels[2] == 140, "Pixel 0 mismatch");
    /* Verify last pixel */
    size_t last = (100 * 100 - 1) * 3;
    TEST_ASSERT(canvas.pixels[last] == 120 && canvas.pixels[last+1] == 130 && canvas.pixels[last+2] == 140, "Last pixel mismatch");

    canvas_free(&canvas);
    TEST_ASSERT(canvas.pixels == NULL, "canvas_free should zero pixels pointer");
    return 1;
}

static int test_canvas_vertical_gradient(void) {
    Canvas canvas;
    canvas_create(&canvas, 10, 100);

    AiColor top = {0, 0, 0};
    AiColor bot = {200, 200, 200};
    int rc = canvas_draw_gradient(&canvas, top, bot);
    TEST_ASSERT(rc == 0, "canvas_draw_gradient failed");

    /* Top row: should be (0, 0, 0) */
    TEST_ASSERT(canvas.pixels[0] == 0 && canvas.pixels[1] == 0 && canvas.pixels[2] == 0, "Top row color mismatch");

    /* Bottom row: should be (200, 200, 200) */
    size_t bot_offset = (99 * 10) * 3;
    TEST_ASSERT(canvas.pixels[bot_offset] == 200 && canvas.pixels[bot_offset+1] == 200 && canvas.pixels[bot_offset+2] == 200, "Bottom row mismatch");

    /* Mid row (y = 50): should be ~100 */
    size_t mid_offset = (50 * 10) * 3;
    TEST_ASSERT(canvas.pixels[mid_offset] >= 95 && canvas.pixels[mid_offset] <= 105, "Mid row gradient mismatch");

    canvas_free(&canvas);
    return 1;
}

static int test_canvas_bitmap_font_rendering(void) {
    Canvas canvas;
    canvas_create(&canvas, 100, 100);
    AiColor bg = {0, 0, 0};
    canvas_fill(&canvas, bg);

    AiColor fg = {255, 255, 255};
    /* Draw '!' at (10, 10) scale 2 */
    int rc = canvas_draw_char(&canvas, 10, 10, '!', 2, fg);
    TEST_ASSERT(rc == 0, "canvas_draw_char failed");

    /* Inspect pixel inside glyph: '!' has column 3 and 4 set */
    /* row 0 with scale 2 at (10, 10): col 3 corresponds to x = 10 + 3*2 = 16 */
    size_t off = (10 * 100 + 16) * 3;
    TEST_ASSERT(canvas.pixels[off] == 255, "Glyph pixel should be set to 255");

    canvas_free(&canvas);
    return 1;
}

static int test_canvas_word_wrap_and_centering(void) {
    Canvas canvas;
    canvas_create(&canvas, 400, 400);
    AiColor bg = {0, 0, 0};
    canvas_fill(&canvas, bg);

    AiColor fg = {255, 255, 255};
    int rc = canvas_draw_text_centered(&canvas, 20, "CENTERED TEXT", 2, fg);
    TEST_ASSERT(rc == 0, "canvas_draw_text_centered failed");

    const char *long_para = "This is a long sentence that should easily wrap across multiple lines within the specified bounding width.";
    int final_y = canvas_draw_text_wrapped(&canvas, 20, 60, 360, long_para, 2, 8, fg);
    TEST_ASSERT(final_y > 80, "Text should have wrapped into multiple lines");

    canvas_free(&canvas);
    return 1;
}

static int test_canvas_save_bmp_header_validity(void) {
    Canvas canvas;
    canvas_create(&canvas, 1080, 1080);
    AiColor top = {15, 23, 42};
    AiColor bot = {30, 27, 75};
    canvas_draw_gradient(&canvas, top, bot);

    const char *tmp_bmp = "/tmp/test_m3_square.bmp";
    unlink(tmp_bmp);

    int rc = canvas_save_bmp(&canvas, tmp_bmp);
    TEST_ASSERT(rc == 0, "canvas_save_bmp failed");

    /* Validate headers directly from disk */
    FILE *f = fopen(tmp_bmp, "rb");
    TEST_ASSERT(f != NULL, "Failed to open written BMP file");

    uint8_t header[54];
    size_t n = fread(header, 1, 54, f);
    fclose(f);
    TEST_ASSERT(n == 54, "Could not read 54 byte header");

    /* BITMAPFILEHEADER */
    TEST_ASSERT(header[0] == 'B' && header[1] == 'M', "Magic must be 'BM'");
    uint32_t bfOffBits = (uint32_t)header[10] | ((uint32_t)header[11] << 8) | ((uint32_t)header[12] << 16) | ((uint32_t)header[13] << 24);
    TEST_ASSERT(bfOffBits == 54, "bfOffBits must be 54");

    /* BITMAPINFOHEADER */
    uint32_t biSize = (uint32_t)header[14] | ((uint32_t)header[15] << 8) | ((uint32_t)header[16] << 16) | ((uint32_t)header[17] << 24);
    TEST_ASSERT(biSize == 40, "biSize must be 40");

    int32_t biWidth = (int32_t)header[18] | ((int32_t)header[19] << 8) | ((int32_t)header[20] << 16) | ((int32_t)header[21] << 24);
    int32_t biHeight = (int32_t)header[22] | ((int32_t)header[23] << 8) | ((int32_t)header[24] << 16) | ((int32_t)header[25] << 24);
    TEST_ASSERT(biWidth == 1080 && biHeight == 1080, "Dimensions must be 1080x1080");

    uint16_t biBitCount = (uint16_t)header[28] | ((uint16_t)header[29] << 8);
    TEST_ASSERT(biBitCount == 24, "biBitCount must be 24 (RGB)");

    /* Validate total file size */
    struct stat st;
    TEST_ASSERT(stat(tmp_bmp, &st) == 0, "stat failed");
    size_t expected_size = 54 + (1080 * 1080 * 3);
    TEST_ASSERT((size_t)st.st_size == expected_size, "File size mismatch for 24-bit 1080x1080 BMP");

    unlink(tmp_bmp);
    canvas_free(&canvas);
    return 1;
}

static int test_canvas_story_safe_zone_margins(void) {
    Canvas canvas;
    int rc = canvas_create(&canvas, AI_STORY_W, AI_STORY_H);
    TEST_ASSERT(rc == 0, "canvas_create failed for 1080x1920 story");

    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    safe_copy(item.category, "BOOK", sizeof(item.category));
    safe_copy(item.title, "Frankenstein; Or, The Modern Prometheus", sizeof(item.title));
    safe_copy(item.creator_author, "Mary Wollstonecraft Shelley", sizeof(item.creator_author));
    safe_copy(item.body_text, "A seminal work of gothic science fiction exploring the consequences of playing god.", sizeof(item.body_text));

    rc = canvas_render_story_layout(&canvas, &item);
    TEST_ASSERT(rc == 0, "canvas_render_story_layout failed");

    /*
     * STRICT STORY SAFE ZONE INVARIANT (Feature 25):
     * Top 250px (y: 0..249) and bottom 250px (y: 1671..1919) must NOT contain any typography!
     * Because the background is a pure vertical linear gradient, every pixel in row y must
     * have identical R, G, B values across all columns x.
     */
    for (int y = 0; y < AI_STORY_SAFE_MARGIN_TOP; y++) {
        const uint8_t *row = canvas.pixels + ((size_t)y * (size_t)canvas.width * 3);
        uint8_t r0 = row[0], g0 = row[1], b0 = row[2];
        for (int x = 1; x < canvas.width; x++) {
            if (row[x * 3 + 0] != r0 || row[x * 3 + 1] != g0 || row[x * 3 + 2] != b0) {
                TEST_ASSERT(0, "Typography detected violating top 250px safe zone!");
            }
        }
    }

    /* Bottom safe zone (y = 1671..1919) */
    for (int y = canvas.height - AI_STORY_SAFE_MARGIN_BOTTOM + 1; y < canvas.height; y++) {
        const uint8_t *row = canvas.pixels + ((size_t)y * (size_t)canvas.width * 3);
        uint8_t r0 = row[0], g0 = row[1], b0 = row[2];
        for (int x = 1; x < canvas.width; x++) {
            if (row[x * 3 + 0] != r0 || row[x * 3 + 1] != g0 || row[x * 3 + 2] != b0) {
                TEST_ASSERT(0, "Typography detected violating bottom 250px safe zone!");
            }
        }
    }

    canvas_free(&canvas);
    return 1;
}

/* ========================================================================= */
/* Features 24, 25 & 27: Feed Post, Story & Draft FSM Integration Tests       */
/* ========================================================================= */

static int test_ai_generate_feed_post_square(void) {
    const char *db_path = "/tmp/test_m3_post_sq.db";
    unlink(db_path);

    Database *db = NULL;
    TEST_ASSERT(db_open(db_path, &db) == 0, "db_open failed");

    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    safe_copy(item.category, "BOOK", sizeof(item.category));
    safe_copy(item.title, "The Great Gatsby", sizeof(item.title));
    safe_copy(item.creator_author, "F. Scott Fitzgerald", sizeof(item.creator_author));
    safe_copy(item.source_type, "INSTAGRAM_DM", sizeof(item.source_type));
    item.created_at = (int64_t)time(NULL);

    int64_t item_id = 0;
    TEST_ASSERT(db_knowledge_create(db, &item, &item_id) == 0, "db_knowledge_create failed");
    item.id = item_id;

    DbDraft draft;
    int rc = ai_generate_feed_post(&g_cfg, db, &item, AI_RATIO_1_1, &draft);
    TEST_ASSERT(rc == 0, "ai_generate_feed_post square failed");
    TEST_ASSERT(strcmp(draft.draft_type, "POST") == 0, "draft_type must be POST");
    TEST_ASSERT(strcmp(draft.aspect_ratio, "1:1") == 0, "aspect_ratio must be 1:1");
    /* Strict Invariant: Newly created drafts MUST start in PENDING_APPROVAL */
    TEST_ASSERT(strcmp(draft.state, "PENDING_APPROVAL") == 0, "Initial state must be PENDING_APPROVAL");
    TEST_ASSERT(draft.knowledge_item_id == item_id, "knowledge_item_id must be linked");
    TEST_ASSERT(strlen(draft.media_path) > 0, "media_path must be populated");

    /* Verify media file exists on disk and is a valid BMP */
    size_t file_size = 0;
    char mime[64];
    TEST_ASSERT(media_preview_get_info(draft.media_path, &file_size, mime, sizeof(mime)) == 0, "media_preview_get_info failed");
    TEST_ASSERT(strcmp(mime, "image/bmp") == 0, "Media MIME must be image/bmp");
    TEST_ASSERT(file_size == 54 + (1080 * 1080 * 3), "File size must match 1080x1080 24-bit BMP");

    media_preview_delete(draft.media_path);
    db_close(db);
    unlink(db_path);
    return 1;
}

static int test_ai_generate_feed_post_portrait(void) {
    const char *db_path = "/tmp/test_m3_post_port.db";
    unlink(db_path);

    Database *db = NULL;
    TEST_ASSERT(db_open(db_path, &db) == 0, "db_open failed");

    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    safe_copy(item.category, "RECIPE", sizeof(item.category));
    safe_copy(item.title, "Tuscan Garlic Herb Chicken", sizeof(item.title));
    safe_copy(item.creator_author, "Chef Maria", sizeof(item.creator_author));
    safe_copy(item.source_type, "MANUAL", sizeof(item.source_type));
    item.created_at = (int64_t)time(NULL);

    int64_t item_id = 0;
    db_knowledge_create(db, &item, &item_id);
    item.id = item_id;

    DbDraft draft;
    int rc = ai_generate_feed_post(&g_cfg, db, &item, AI_RATIO_4_5, &draft);
    TEST_ASSERT(rc == 0, "ai_generate_feed_post portrait failed");
    TEST_ASSERT(strcmp(draft.draft_type, "POST") == 0, "draft_type must be POST");
    TEST_ASSERT(strcmp(draft.aspect_ratio, "4:5") == 0, "aspect_ratio must be 4:5");
    TEST_ASSERT(strcmp(draft.state, "PENDING_APPROVAL") == 0, "Initial state must be PENDING_APPROVAL");

    size_t file_size = 0;
    char mime[64];
    TEST_ASSERT(media_preview_get_info(draft.media_path, &file_size, mime, sizeof(mime)) == 0, "info failed");
    TEST_ASSERT(file_size == 54 + (1080 * 1350 * 3), "File size must match 1080x1350 24-bit BMP");

    media_preview_delete(draft.media_path);
    db_close(db);
    unlink(db_path);
    return 1;
}

static int test_ai_generate_story_9x16(void) {
    const char *db_path = "/tmp/test_m3_story.db";
    unlink(db_path);

    Database *db = NULL;
    TEST_ASSERT(db_open(db_path, &db) == 0, "db_open failed");

    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    safe_copy(item.category, "QUOTE", sizeof(item.category));
    safe_copy(item.title, "Simplicity is the ultimate sophistication.", sizeof(item.title));
    safe_copy(item.creator_author, "Leonardo da Vinci", sizeof(item.creator_author));
    safe_copy(item.source_type, "INSTAGRAM_DM", sizeof(item.source_type));
    item.created_at = (int64_t)time(NULL);

    int64_t item_id = 0;
    db_knowledge_create(db, &item, &item_id);
    item.id = item_id;

    DbDraft draft;
    int rc = ai_generate_story(&g_cfg, db, &item, &draft);
    TEST_ASSERT(rc == 0, "ai_generate_story failed");
    TEST_ASSERT(strcmp(draft.draft_type, "STORY") == 0, "draft_type must be STORY");
    TEST_ASSERT(strcmp(draft.aspect_ratio, "9:16") == 0, "aspect_ratio must be 9:16");
    TEST_ASSERT(strcmp(draft.state, "PENDING_APPROVAL") == 0, "Initial state must be PENDING_APPROVAL");
    TEST_ASSERT(draft.knowledge_item_id == item_id, "knowledge_item_id must be linked");

    size_t file_size = 0;
    char mime[64];
    TEST_ASSERT(media_preview_get_info(draft.media_path, &file_size, mime, sizeof(mime)) == 0, "info failed");
    TEST_ASSERT(file_size == 54 + (1080 * 1920 * 3), "File size must match 1080x1920 24-bit BMP");

    media_preview_delete(draft.media_path);
    db_close(db);
    unlink(db_path);
    return 1;
}

static int test_media_preview_handler(void) {
    const char *test_file = "/tmp/test_media_preview.bmp";
    unlink(test_file);

    Canvas c;
    canvas_create(&c, 10, 10);
    AiColor col = {50, 60, 70};
    canvas_fill(&c, col);
    canvas_save_bmp(&c, test_file);
    canvas_free(&c);

    size_t sz = 0;
    char mime[64];
    int rc = media_preview_get_info(test_file, &sz, mime, sizeof(mime));
    TEST_ASSERT(rc == 0, "media_preview_get_info failed");
    TEST_ASSERT(strcmp(mime, "image/bmp") == 0, "MIME type must be image/bmp");
    TEST_ASSERT(sz == 54 + (10 * 10 * 3) + (10 * 2), "Size must match padded BMP");

    uint8_t buffer[1024];
    size_t read_len = 0;
    rc = media_preview_read(test_file, buffer, sizeof(buffer), &read_len);
    TEST_ASSERT(rc == 0, "media_preview_read failed");
    TEST_ASSERT(read_len == sz, "Read length must match file size");
    TEST_ASSERT(buffer[0] == 'B' && buffer[1] == 'M', "Magic must be BM");

    rc = media_preview_delete(test_file);
    TEST_ASSERT(rc == 0, "media_preview_delete failed");
    TEST_ASSERT(access(test_file, F_OK) != 0, "File should have been deleted");

    return 1;
}

static int test_full_m3_pipeline_e2e(void) {
    const char *db_path = "/tmp/test_m3_pipeline_e2e.db";
    unlink(db_path);

    Database *db = NULL;
    TEST_ASSERT(db_open(db_path, &db) == 0, "db_open failed");

    /* 1. Ingest 4 Knowledge Items */
    DbKnowledgeItem items[4];
    memset(items, 0, sizeof(items));

    safe_copy(items[0].category, "BOOK", sizeof(items[0].category));
    safe_copy(items[0].title, "Dracula", sizeof(items[0].title));
    safe_copy(items[0].creator_author, "Bram Stoker", sizeof(items[0].creator_author));
    safe_copy(items[0].source_type, "INSTAGRAM_DM", sizeof(items[0].source_type));
    items[0].created_at = (int64_t)time(NULL);

    safe_copy(items[1].category, "MOVIE", sizeof(items[1].category));
    safe_copy(items[1].title, "Casablanca", sizeof(items[1].title));
    safe_copy(items[1].creator_author, "Michael Curtiz", sizeof(items[1].creator_author));
    safe_copy(items[1].source_type, "INSTAGRAM_DM", sizeof(items[1].source_type));
    items[1].created_at = (int64_t)time(NULL);

    safe_copy(items[2].category, "RECIPE", sizeof(items[2].category));
    safe_copy(items[2].title, "Rustic Tomato Basil Soup", sizeof(items[2].title));
    safe_copy(items[2].creator_author, "Aunt Clara", sizeof(items[2].creator_author));
    safe_copy(items[2].source_type, "INSTAGRAM_DM", sizeof(items[2].source_type));
    items[2].created_at = (int64_t)time(NULL);

    safe_copy(items[3].category, "QUOTE", sizeof(items[3].category));
    safe_copy(items[3].title, "In the middle of difficulty lies opportunity.", sizeof(items[3].title));
    safe_copy(items[3].creator_author, "Albert Einstein", sizeof(items[3].creator_author));
    safe_copy(items[3].source_type, "INSTAGRAM_DM", sizeof(items[3].source_type));
    items[3].created_at = (int64_t)time(NULL);

    for (int i = 0; i < 4; i++) {
        int64_t kid = 0;
        TEST_ASSERT(db_knowledge_create(db, &items[i], &kid) == 0, "Failed to create knowledge item");
        items[i].id = kid;
    }

    /* 2. Synthesize Feed Posts and Stories across aspect ratios */
    DbDraft draft0, draft1, draft2, draft3;
    TEST_ASSERT(ai_generate_feed_post(&g_cfg, db, &items[0], AI_RATIO_1_1, &draft0) == 0, "Post 0 failed");
    TEST_ASSERT(ai_generate_feed_post(&g_cfg, db, &items[1], AI_RATIO_4_5, &draft1) == 0, "Post 1 failed");
    TEST_ASSERT(ai_generate_story(&g_cfg, db, &items[2], &draft2) == 0, "Story 2 failed");
    TEST_ASSERT(ai_generate_story(&g_cfg, db, &items[3], &draft3) == 0, "Story 3 failed");

    /* 3. Verify All Drafts In SQLite Table with state = 'PENDING_APPROVAL' */
    DbDraft pending_drafts[10];
    int pending_count = 0;
    TEST_ASSERT(db_draft_list_by_state(db, "PENDING_APPROVAL", pending_drafts, 10, &pending_count) == 0, "list failed");
    TEST_ASSERT(pending_count == 4, "Must have exactly 4 drafts in PENDING_APPROVAL");

    /* 4. Verify Lookup by Knowledge Item ID */
    DbDraft lookup_draft;
    TEST_ASSERT(db_draft_get_by_knowledge_item_id(db, items[0].id, &lookup_draft) == 0, "Lookup by kid failed");
    TEST_ASSERT(lookup_draft.id == draft0.id, "Draft ID mismatch in lookup");
    TEST_ASSERT(strcmp(lookup_draft.aspect_ratio, "1:1") == 0, "Ratio mismatch in lookup");

    /* 5. Invariant check: ZERO drafts in PUBLISHED or APPROVED state */
    DbDraft approved_drafts[10];
    int approved_count = 0;
    TEST_ASSERT(db_draft_list_by_state(db, "APPROVED", approved_drafts, 10, &approved_count) == 0, "list approved failed");
    TEST_ASSERT(approved_count == 0, "Zero auto-publish invariant: Approved count must be 0");

    DbDraft published_drafts[10];
    int published_count = 0;
    TEST_ASSERT(db_draft_list_by_state(db, "PUBLISHED", published_drafts, 10, &published_count) == 0, "list published failed");
    TEST_ASSERT(published_count == 0, "Zero auto-publish invariant: Published count must be 0");

    /* Clean up files and DB */
    media_preview_delete(draft0.media_path);
    media_preview_delete(draft1.media_path);
    media_preview_delete(draft2.media_path);
    media_preview_delete(draft3.media_path);

    db_close(db);
    unlink(db_path);
    return 1;
}

/* ========================================================================= */
/* Test Suite Main Entrypoint                                                */
/* ========================================================================= */

int main(void) {
    printf("\n============================================================\n");
    printf(" Running Milestone M3 AI Generation & Visual Engine Test Suite\n");
    printf("============================================================\n");

    /* Start mock server on ephemeral port */
    if (mock_server_start(0, &g_mock_server) != 0) {
        fprintf(stderr, "Failed to start mock server\n");
        return 1;
    }
    g_mock_port = mock_server_get_port(g_mock_server);
    printf(" Mock server listening on port %d\n\n", g_mock_port);

    /* Setup configuration with mock settings */
    config_set_defaults(&g_cfg);
    g_cfg.mock_external_apis = 1;
    g_cfg.ai_mock_mode = 1;
    g_cfg.mock_server_port = g_mock_port;
    safe_copy(g_cfg.mock_server_host, "127.0.0.1", sizeof(g_cfg.mock_server_host));
    safe_copy(g_cfg.media_storage_dir, "/tmp/test_m3_media", sizeof(g_cfg.media_storage_dir));
    mkdir(g_cfg.media_storage_dir, 0755);

    /* Run all 25 tests */
    RUN_TEST(test_ai_prompt_build_book);
    RUN_TEST(test_ai_prompt_build_movie);
    RUN_TEST(test_ai_prompt_build_recipe);
    RUN_TEST(test_ai_prompt_build_quote);
    RUN_TEST(test_ai_prompt_hashtag_count);
    RUN_TEST(test_ai_prompt_json_parser_clean);
    RUN_TEST(test_ai_prompt_json_parser_fenced_and_escaped);
    RUN_TEST(test_ai_aspect_ratio_conversions);
    RUN_TEST(test_ai_client_init_and_cleanup);
    RUN_TEST(test_ai_gemini_client_mock_query);
    RUN_TEST(test_ai_openai_chat_mock_query);
    RUN_TEST(test_ai_openai_image_mock_query);
    RUN_TEST(test_ai_client_exponential_backoff);
    RUN_TEST(test_ai_client_offline_mock_fallback);
    RUN_TEST(test_canvas_create_and_fill);
    RUN_TEST(test_canvas_vertical_gradient);
    RUN_TEST(test_canvas_bitmap_font_rendering);
    RUN_TEST(test_canvas_word_wrap_and_centering);
    RUN_TEST(test_canvas_save_bmp_header_validity);
    RUN_TEST(test_canvas_story_safe_zone_margins);
    RUN_TEST(test_ai_generate_feed_post_square);
    RUN_TEST(test_ai_generate_feed_post_portrait);
    RUN_TEST(test_ai_generate_story_9x16);
    RUN_TEST(test_media_preview_handler);
    RUN_TEST(test_full_m3_pipeline_e2e);

    /* Stop mock server and clean temporary directory */
    mock_server_stop(g_mock_server);
    rmdir(g_cfg.media_storage_dir);

    printf("\n============================================================\n");
    if (g_tests_passed == g_tests_run && g_tests_run == 25) {
        printf(" [SUCCESS] All 25 Milestone M3 Unit Tests Passed (100%% Green)\n");
        printf("============================================================\n");
        return 0;
    } else {
        printf(" [FAILED] %d/%d tests passed\n", g_tests_passed, g_tests_run);
        printf("============================================================\n");
        return 1;
    }
}
