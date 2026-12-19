/**
 * @file ai_generator.h
 * @brief AI Post & Story Generation Subsystem for Milestone M3.
 *
 * Implements Features 22–27:
 * - Feature 22: Concept & Caption Prompt Synthesizer
 * - Feature 23: AI Service Client (Gemini & OpenAI) with Exponential Backoff
 * - Feature 24: Feed Post Visual Synthesizer (1:1 & 4:5 aspect ratios)
 * - Feature 25: Story Visual Synthesizer (9:16 aspect ratio with 250px safe margins)
 * - Feature 26: Procedural Canvas Image Generator (pure C BMP software rasterizer)
 * - Feature 27: Asset Storage & Media Preview Handler (atomic persistence to data/media/)
 */

#ifndef AI_GENERATOR_H
#define AI_GENERATOR_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "config.h"
#include "db.h"
#include "sys_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Instagram Standard Media Dimensions */
#define AI_FEED_SQUARE_W           1080
#define AI_FEED_SQUARE_H           1080
#define AI_FEED_PORTRAIT_W         1080
#define AI_FEED_PORTRAIT_H         1350
#define AI_STORY_W                 1080
#define AI_STORY_H                 1920

/* Story Safe Margins */
#define AI_STORY_SAFE_MARGIN_TOP    250
#define AI_STORY_SAFE_MARGIN_BOTTOM 250

/* Buffer Limits & Invariants */
#define AI_MAX_CAPTION_LEN         2048
#define AI_MAX_HASHTAGS_LEN        512
#define AI_MAX_PROMPT_LEN          4096
#define AI_MAX_PATH_LEN            512
#define AI_MAX_URL_LEN             512
#define AI_MIN_HASHTAG_COUNT       5
#define AI_MAX_HASHTAG_COUNT       15

/* Aspect Ratios */
typedef enum {
    AI_RATIO_1_1 = 0,  /* 1080x1080 Feed Square */
    AI_RATIO_4_5 = 1,  /* 1080x1350 Feed Portrait */
    AI_RATIO_9_16 = 2  /* 1080x1920 Vertical Story */
} AiAspectRatio;

/* Draft Types */
typedef enum {
    AI_DRAFT_POST  = 1,
    AI_DRAFT_STORY = 2
} AiDraftType;

/* AI Provider Selection */
typedef enum {
    AI_PROVIDER_GEMINI      = 1,
    AI_PROVIDER_OPENAI_CHAT = 2,
    AI_PROVIDER_IMAGE_GEN   = 3
} AiProviderType;

/* 24-bit RGB Color */
typedef struct {
    uint8_t r;
    uint8_t g;
    uint8_t b;
} AiColor;

/* Synthesized Prompt & Content Result */
typedef struct {
    char media_type[32];               /* "FEED_POST", "STORY" */
    char aspect_ratio[32];             /* "1:1", "4:5", "9:16" */
    char caption[AI_MAX_CAPTION_LEN];
    char hook[512];                    /* Hook (<125 chars) before fold */
    char call_to_action[512];          /* Clear CTA */
    char hashtags[AI_MAX_HASHTAGS_LEN];
    int  hashtag_count;
    char image_prompt[1024];
    char overlay_text[512];
} AiPromptResult;

typedef AiPromptResult AiGeneratedContent;

/* AI Service Client Configuration & State */
typedef struct {
    char gemini_api_key[128];
    char gemini_model[64];
    char gemini_api_base_url[256];
    char image_gen_api_url[256];
    char image_gen_api_key[128];
    char image_gen_model[64];
    int  mock_mode;
    char mock_host[64];
    int  mock_port;
    int  max_retries;
    int  initial_backoff_ms;
    int  max_backoff_ms;
    int  timeout_sec;
} AiClient;

/* Procedural Canvas Context */
typedef struct {
    int      width;
    int      height;
    uint8_t *pixels;       /* RGB24 scanlines: width * height * 3 */
    size_t   buffer_size;
    bool     owns_memory;
} Canvas;

/* ========================================================================= */
/* Feature 22: Concept & Caption Prompt Synthesizer                          */
/* ========================================================================= */

int ai_prompt_build(const DbKnowledgeItem *item,
                    AiAspectRatio ratio,
                    const char *extra_instructions,
                    char *out_prompt,
                    size_t prompt_cap);

int ai_prompt_synthesize_local(const DbKnowledgeItem *item,
                               AiAspectRatio ratio,
                               AiPromptResult *out_result);

int ai_prompt_parse_json(const char *json_str, AiPromptResult *out_result);

int ai_validate_hashtags(const char *hashtags_str, int *out_count);

const char *ai_aspect_ratio_to_str(AiAspectRatio ratio);
int ai_aspect_ratio_from_str(const char *str, AiAspectRatio *out_ratio);

/* ========================================================================= */
/* Feature 23: AI Service Client (Gemini & OpenAI)                           */
/* ========================================================================= */

int ai_client_init(AiClient *client, const AppConfig *cfg);
int ai_client_cleanup(AiClient *client);

int ai_query_text(const AiClient *client,
                  const char *prompt,
                  char *out_json,
                  size_t max_len);

int ai_query_image(const AiClient *client,
                   const char *image_prompt,
                   AiAspectRatio ratio,
                   char *out_image_url_or_b64,
                   size_t max_len);

/* ========================================================================= */
/* Feature 26: Procedural Canvas Image Generator                             */
/* ========================================================================= */

int canvas_create(Canvas *canvas, int width, int height);
void canvas_free(Canvas *canvas);

int canvas_fill(Canvas *canvas, AiColor color);
int canvas_draw_gradient(Canvas *canvas, AiColor top_color, AiColor bottom_color);
int canvas_draw_char(Canvas *canvas, int x, int y, char c, int scale, AiColor color);
int canvas_draw_text(Canvas *canvas, int x, int y, const char *text, int scale, AiColor color);
int canvas_draw_text_centered(Canvas *canvas, int y, const char *text, int scale, AiColor color);
int canvas_draw_text_wrapped(Canvas *canvas, int x, int y, int max_width,
                             const char *text, int scale, int line_spacing, AiColor color);
int canvas_save_bmp(const Canvas *canvas, const char *file_path);

int canvas_render_post_layout(Canvas *canvas, const DbKnowledgeItem *item, AiAspectRatio ratio);
int canvas_render_story_layout(Canvas *canvas, const DbKnowledgeItem *item);

/* ========================================================================= */
/* Features 24 & 25: Feed Post & Story Visual Synthesizers                   */
/* ========================================================================= */

int ai_generate_feed_post(const AppConfig *cfg,
                          Database *db,
                          const DbKnowledgeItem *item,
                          AiAspectRatio ratio,
                          DbDraft *out_draft);

int ai_generate_story(const AppConfig *cfg,
                      Database *db,
                      const DbKnowledgeItem *item,
                      DbDraft *out_draft);

/* ========================================================================= */
/* Feature 27: Asset Storage & Media Preview Handler                         */
/* ========================================================================= */

int ai_create_draft(Database *db,
                    const char *draft_type,
                    const char *aspect_ratio,
                    const char *caption,
                    const char *hashtags,
                    const char *media_path,
                    int64_t knowledge_item_id,
                    int64_t *out_draft_id);

int media_preview_get_info(const char *media_path,
                           size_t *out_size,
                           char *out_mime,
                           size_t mime_cap);

int media_preview_read(const char *media_path,
                       uint8_t *out_buffer,
                       size_t buffer_cap,
                       size_t *out_read_len);

int media_preview_delete(const char *media_path);

#ifdef __cplusplus
}
#endif

#endif /* AI_GENERATOR_H */
