/**
 * @file ai_generator.c
 * @brief Hardened Pure C AI Post & Story Generation Subsystem Implementation.
 *
 * Implements Features 22–27 for Milestone M3:
 * - F22: Concept & caption prompt synthesizer from knowledge base records.
 * - F23: Native HTTP AI REST client (Gemini v1beta & OpenAI v1) with exponential backoff & full jitter.
 * - F24: Feed post visual synthesizer (1:1 and 4:5 aspect ratios).
 * - F25: Story visual synthesizer (9:16 aspect ratio with 250px safe margins).
 * - F26: Pure C procedural canvas software rasterizer (24-bit BMP, gradients, typography, zero external graphics dependencies).
 * - F27: Asset persistence in data/media/ and SQLite draft FSM (state = PENDING_APPROVAL).
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "ai_generator.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/stat.h>
#include <curl/curl.h>

/* ========================================================================= */
/* Safe String Helper                                                        */
/* ========================================================================= */

static void safe_str_copy(char *dest, const char *src, size_t dest_size) {
    if (!dest || dest_size == 0) return;
    if (!src) {
        dest[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dest_size) {
        len = dest_size - 1;
    }
    memcpy(dest, src, len);
    dest[len] = '\0';
}

/* ========================================================================= */
/* Embedded 8x8 ASCII Font Table (ASCII 32 to 126, 95 glyphs)                */
/* ========================================================================= */

static const uint8_t g_font_8x8[95][8] = {
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, /* 32 ' ' */
    {0x18,0x18,0x18,0x18,0x18,0x00,0x18,0x00}, /* 33 '!' */
    {0x66,0x66,0x24,0x00,0x00,0x00,0x00,0x00}, /* 34 '"' */
    {0x24,0x7E,0x24,0x24,0x7E,0x24,0x00,0x00}, /* 35 '#' */
    {0x18,0x7E,0x18,0x3C,0x06,0x7E,0x18,0x00}, /* 36 '$' */
    {0x00,0x62,0x64,0x08,0x10,0x26,0x46,0x00}, /* 37 '%' */
    {0x38,0x44,0x38,0x54,0x4A,0x44,0x3A,0x00}, /* 38 '&' */
    {0x18,0x18,0x08,0x00,0x00,0x00,0x00,0x00}, /* 39 '\'' */
    {0x0C,0x18,0x30,0x30,0x30,0x18,0x0C,0x00}, /* 40 '(' */
    {0x30,0x18,0x0C,0x0C,0x0C,0x18,0x30,0x00}, /* 41 ')' */
    {0x00,0x66,0x3C,0xFF,0x3C,0x66,0x00,0x00}, /* 42 '*' */
    {0x00,0x18,0x18,0x7E,0x18,0x18,0x00,0x00}, /* 43 '+' */
    {0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x08}, /* 44 ',' */
    {0x00,0x00,0x00,0x7E,0x00,0x00,0x00,0x00}, /* 45 '-' */
    {0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x00}, /* 46 '.' */
    {0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x00}, /* 47 '/' */
    {0x3C,0x46,0x4A,0x52,0x62,0x3C,0x00,0x00}, /* 48 '0' */
    {0x18,0x28,0x08,0x08,0x08,0x3E,0x00,0x00}, /* 49 '1' */
    {0x3C,0x42,0x04,0x18,0x20,0x7E,0x00,0x00}, /* 50 '2' */
    {0x3C,0x42,0x1C,0x02,0x42,0x3C,0x00,0x00}, /* 51 '3' */
    {0x08,0x18,0x28,0x48,0x7E,0x08,0x00,0x00}, /* 52 '4' */
    {0x7E,0x40,0x7C,0x02,0x42,0x3C,0x00,0x00}, /* 53 '5' */
    {0x1C,0x20,0x7C,0x42,0x42,0x3C,0x00,0x00}, /* 54 '6' */
    {0x7E,0x02,0x04,0x08,0x10,0x20,0x00,0x00}, /* 55 '7' */
    {0x3C,0x42,0x3C,0x42,0x42,0x3C,0x00,0x00}, /* 56 '8' */
    {0x3C,0x42,0x42,0x3E,0x04,0x38,0x00,0x00}, /* 57 '9' */
    {0x00,0x18,0x18,0x00,0x18,0x18,0x00,0x00}, /* 58 ':' */
    {0x00,0x18,0x18,0x00,0x18,0x18,0x08,0x00}, /* 59 ';' */
    {0x06,0x18,0x60,0x60,0x18,0x06,0x00,0x00}, /* 60 '<' */
    {0x00,0x7E,0x00,0x7E,0x00,0x00,0x00,0x00}, /* 61 '=' */
    {0x60,0x18,0x06,0x06,0x18,0x60,0x00,0x00}, /* 62 '>' */
    {0x3C,0x42,0x04,0x08,0x00,0x08,0x00,0x00}, /* 63 '?' */
    {0x3C,0x42,0x5A,0x52,0x5A,0x3C,0x00,0x00}, /* 64 '@' */
    {0x18,0x24,0x42,0x7E,0x42,0x42,0x00,0x00}, /* 65 'A' */
    {0x7C,0x42,0x7C,0x42,0x42,0x7C,0x00,0x00}, /* 66 'B' */
    {0x3C,0x42,0x40,0x40,0x42,0x3C,0x00,0x00}, /* 67 'C' */
    {0x78,0x44,0x42,0x42,0x44,0x78,0x00,0x00}, /* 68 'D' */
    {0x7E,0x40,0x7C,0x40,0x40,0x7E,0x00,0x00}, /* 69 'E' */
    {0x7E,0x40,0x7C,0x40,0x40,0x40,0x00,0x00}, /* 70 'F' */
    {0x3C,0x42,0x40,0x4E,0x42,0x3C,0x00,0x00}, /* 71 'G' */
    {0x42,0x42,0x7E,0x42,0x42,0x42,0x00,0x00}, /* 72 'H' */
    {0x3E,0x08,0x08,0x08,0x08,0x3E,0x00,0x00}, /* 73 'I' */
    {0x02,0x02,0x02,0x02,0x42,0x3C,0x00,0x00}, /* 74 'J' */
    {0x44,0x48,0x70,0x48,0x44,0x42,0x00,0x00}, /* 75 'K' */
    {0x40,0x40,0x40,0x40,0x40,0x7E,0x00,0x00}, /* 76 'L' */
    {0x42,0x66,0x5A,0x42,0x42,0x42,0x00,0x00}, /* 77 'M' */
    {0x42,0x62,0x52,0x4A,0x46,0x42,0x00,0x00}, /* 78 'N' */
    {0x3C,0x42,0x42,0x42,0x42,0x3C,0x00,0x00}, /* 79 'O' */
    {0x7C,0x42,0x7C,0x40,0x40,0x40,0x00,0x00}, /* 80 'P' */
    {0x3C,0x42,0x42,0x4A,0x44,0x3A,0x00,0x00}, /* 81 'Q' */
    {0x7C,0x42,0x7C,0x48,0x44,0x42,0x00,0x00}, /* 82 'R' */
    {0x3C,0x40,0x3C,0x02,0x42,0x3C,0x00,0x00}, /* 83 'S' */
    {0x7E,0x08,0x08,0x08,0x08,0x08,0x00,0x00}, /* 84 'T' */
    {0x42,0x42,0x42,0x42,0x42,0x3C,0x00,0x00}, /* 85 'U' */
    {0x42,0x42,0x42,0x24,0x24,0x18,0x00,0x00}, /* 86 'V' */
    {0x42,0x42,0x42,0x5A,0x66,0x42,0x00,0x00}, /* 87 'W' */
    {0x42,0x24,0x18,0x18,0x24,0x42,0x00,0x00}, /* 88 'X' */
    {0x42,0x24,0x18,0x08,0x08,0x08,0x00,0x00}, /* 89 'Y' */
    {0x7E,0x04,0x08,0x10,0x20,0x7E,0x00,0x00}, /* 90 'Z' */
    {0x3C,0x20,0x20,0x20,0x20,0x3C,0x00,0x00}, /* 91 '[' */
    {0x80,0x40,0x20,0x10,0x08,0x04,0x02,0x00}, /* 92 '\\' */
    {0x3C,0x04,0x04,0x04,0x04,0x3C,0x00,0x00}, /* 93 ']' */
    {0x10,0x28,0x44,0x00,0x00,0x00,0x00,0x00}, /* 94 '^' */
    {0x00,0x00,0x00,0x00,0x00,0x7E,0x00,0x00}, /* 95 '_' */
    {0x10,0x08,0x00,0x00,0x00,0x00,0x00,0x00}, /* 96 '`' */
    {0x00,0x3C,0x02,0x3E,0x42,0x3E,0x00,0x00}, /* 97 'a' */
    {0x40,0x5C,0x62,0x42,0x62,0x5C,0x00,0x00}, /* 98 'b' */
    {0x00,0x3C,0x40,0x40,0x42,0x3C,0x00,0x00}, /* 99 'c' */
    {0x02,0x3A,0x46,0x42,0x46,0x3A,0x00,0x00}, /* 100 'd' */
    {0x00,0x3C,0x42,0x7E,0x40,0x3C,0x00,0x00}, /* 101 'e' */
    {0x1C,0x20,0x7C,0x20,0x20,0x20,0x00,0x00}, /* 102 'f' */
    {0x00,0x3A,0x46,0x46,0x3E,0x02,0x3C,0x00}, /* 103 'g' */
    {0x40,0x5C,0x62,0x42,0x42,0x42,0x00,0x00}, /* 104 'h' */
    {0x10,0x00,0x30,0x10,0x10,0x38,0x00,0x00}, /* 105 'i' */
    {0x08,0x00,0x18,0x08,0x08,0x48,0x30,0x00}, /* 106 'j' */
    {0x40,0x48,0x50,0x60,0x50,0x48,0x00,0x00}, /* 107 'k' */
    {0x30,0x10,0x10,0x10,0x10,0x38,0x00,0x00}, /* 108 'l' */
    {0x00,0x7E,0x5A,0x5A,0x42,0x42,0x00,0x00}, /* 109 'm' */
    {0x00,0x5C,0x62,0x42,0x42,0x42,0x00,0x00}, /* 110 'n' */
    {0x00,0x3C,0x42,0x42,0x42,0x3C,0x00,0x00}, /* 111 'o' */
    {0x00,0x5C,0x62,0x42,0x62,0x5C,0x40,0x00}, /* 112 'p' */
    {0x00,0x3A,0x46,0x42,0x46,0x3A,0x02,0x00}, /* 113 'q' */
    {0x00,0x5C,0x62,0x40,0x40,0x40,0x00,0x00}, /* 114 'r' */
    {0x00,0x3E,0x40,0x3C,0x02,0x7C,0x00,0x00}, /* 115 's' */
    {0x20,0x7C,0x20,0x20,0x22,0x1C,0x00,0x00}, /* 116 't' */
    {0x00,0x42,0x42,0x42,0x46,0x3A,0x00,0x00}, /* 117 'u' */
    {0x00,0x42,0x42,0x24,0x24,0x18,0x00,0x00}, /* 118 'v' */
    {0x00,0x42,0x5A,0x5A,0x66,0x42,0x00,0x00}, /* 119 'w' */
    {0x00,0x42,0x24,0x18,0x24,0x42,0x00,0x00}, /* 120 'x' */
    {0x00,0x42,0x42,0x3E,0x02,0x3C,0x00,0x00}, /* 121 'y' */
    {0x00,0x7E,0x08,0x10,0x20,0x7E,0x00,0x00}, /* 122 'z' */
    {0x0C,0x18,0x18,0x30,0x18,0x18,0x0C,0x00}, /* 123 '{' */
    {0x18,0x18,0x18,0x00,0x18,0x18,0x18,0x00}, /* 124 '|' */
    {0x30,0x18,0x18,0x0C,0x18,0x18,0x30,0x00}, /* 125 '}' */
    {0x00,0x2A,0x54,0x00,0x00,0x00,0x00,0x00}  /* 126 '~' */
};

/* ========================================================================= */
/* Feature 26: Pure C Procedural Canvas Software Rasterizer                  */
/* ========================================================================= */

int canvas_create(Canvas *canvas, int width, int height) {
    if (!canvas || width <= 0 || height <= 0) return -1;
    size_t size = (size_t)width * (size_t)height * 3;
    uint8_t *pixels = (uint8_t *)calloc(1, size);
    if (!pixels) return -1;

    canvas->width = width;
    canvas->height = height;
    canvas->pixels = pixels;
    canvas->buffer_size = size;
    canvas->owns_memory = true;
    return 0;
}

void canvas_free(Canvas *canvas) {
    if (!canvas) return;
    if (canvas->pixels && canvas->owns_memory) {
        free(canvas->pixels);
    }
    canvas->pixels = NULL;
    canvas->width = 0;
    canvas->height = 0;
    canvas->buffer_size = 0;
    canvas->owns_memory = false;
}

int canvas_fill(Canvas *canvas, AiColor color) {
    if (!canvas || !canvas->pixels) return -1;
    size_t total_pixels = (size_t)canvas->width * (size_t)canvas->height;
    uint8_t *ptr = canvas->pixels;
    for (size_t i = 0; i < total_pixels; i++) {
        *ptr++ = color.r;
        *ptr++ = color.g;
        *ptr++ = color.b;
    }
    return 0;
}

int canvas_draw_gradient(Canvas *canvas, AiColor top_color, AiColor bottom_color) {
    if (!canvas || !canvas->pixels) return -1;
    int W = canvas->width;
    int H = canvas->height;
    if (H <= 0 || W <= 0) return -1;

    for (int y = 0; y < H; y++) {
        float t = (H > 1) ? ((float)y / (float)(H - 1)) : 0.0f;
        uint8_t r = (uint8_t)(top_color.r + t * (bottom_color.r - top_color.r));
        uint8_t g = (uint8_t)(top_color.g + t * (bottom_color.g - top_color.g));
        uint8_t b = (uint8_t)(top_color.b + t * (bottom_color.b - top_color.b));

        uint8_t *row_ptr = canvas->pixels + ((size_t)y * (size_t)W * 3);
        for (int x = 0; x < W; x++) {
            *row_ptr++ = r;
            *row_ptr++ = g;
            *row_ptr++ = b;
        }
    }
    return 0;
}

int canvas_draw_char(Canvas *canvas, int x, int y, char c, int scale, AiColor color) {
    if (!canvas || !canvas->pixels || scale <= 0) return -1;
    if (c < 32 || c > 126) c = ' ';
    const uint8_t *glyph = g_font_8x8[(unsigned char)c - 32];
    int W = canvas->width;
    int H = canvas->height;

    for (int row = 0; row < 8; row++) {
        uint8_t row_bits = glyph[row];
        for (int col = 0; col < 8; col++) {
            if (row_bits & (0x80 >> col)) {
                for (int dy = 0; dy < scale; dy++) {
                    int py = y + row * scale + dy;
                    if (py < 0 || py >= H) continue;
                    for (int dx = 0; dx < scale; dx++) {
                        int px = x + col * scale + dx;
                        if (px < 0 || px >= W) continue;
                        size_t offset = ((size_t)py * (size_t)W + (size_t)px) * 3;
                        canvas->pixels[offset + 0] = color.r;
                        canvas->pixels[offset + 1] = color.g;
                        canvas->pixels[offset + 2] = color.b;
                    }
                }
            }
        }
    }
    return 0;
}

int canvas_draw_text(Canvas *canvas, int x, int y, const char *text, int scale, AiColor color) {
    if (!canvas || !text || scale <= 0) return -1;
    int cur_x = x;
    int step = 8 * scale + 2 * scale;
    for (size_t i = 0; text[i] != '\0'; i++) {
        canvas_draw_char(canvas, cur_x, y, text[i], scale, color);
        cur_x += step;
    }
    return 0;
}

static int canvas_draw_text_with_shadow(Canvas *canvas, int x, int y, const char *text, int scale,
                                        AiColor fg_color, AiColor shadow_color) {
    if (!canvas || !text || scale <= 0) return -1;
    int shadow_offset = (scale > 1) ? (scale / 2 + 1) : 1;
    canvas_draw_text(canvas, x + shadow_offset, y + shadow_offset, text, scale, shadow_color);
    canvas_draw_text(canvas, x, y, text, scale, fg_color);
    return 0;
}

int canvas_draw_text_centered(Canvas *canvas, int y, const char *text, int scale, AiColor color) {
    if (!canvas || !text || scale <= 0) return -1;
    size_t len = strlen(text);
    if (len == 0) return 0;
    int total_width = (int)len * (8 * scale + 2 * scale) - (2 * scale);
    int x = (canvas->width - total_width) / 2;
    if (x < 0) x = 0;
    return canvas_draw_text(canvas, x, y, text, scale, color);
}

int canvas_draw_text_wrapped(Canvas *canvas, int x, int y, int max_width,
                             const char *text, int scale, int line_spacing, AiColor color) {
    if (!canvas || !text || scale <= 0 || max_width <= 0) return -1;
    int char_adv = 8 * scale + 2 * scale;
    int line_h = 8 * scale + line_spacing;
    int cur_x = x;
    int cur_y = y;

    const char *p = text;
    while (*p) {
        while (*p == ' ') p++;
        if (!*p) break;

        const char *word_start = p;
        while (*p && *p != ' ' && *p != '\n') p++;
        size_t word_len = (size_t)(p - word_start);

        int word_px = (int)word_len * char_adv;
        if (cur_x > x && (cur_x + word_px - (2 * scale)) > (x + max_width)) {
            cur_x = x;
            cur_y += line_h;
        }

        if (cur_y + 8 * scale > canvas->height) {
            break; /* Stop if exceeding canvas bounds */
        }

        for (size_t i = 0; i < word_len; i++) {
            canvas_draw_char(canvas, cur_x, cur_y, word_start[i], scale, color);
            cur_x += char_adv;
        }
        cur_x += char_adv; /* Space after word */

        if (*p == '\n') {
            cur_x = x;
            cur_y += line_h;
            p++;
        }
    }
    return cur_y + line_h;
}

int canvas_save_bmp(const Canvas *canvas, const char *file_path) {
    if (!canvas || !canvas->pixels || !file_path) return -1;
    int W = canvas->width;
    int H = canvas->height;
    if (W <= 0 || H <= 0) return -1;

    /* Stride padded to 4-byte multiple */
    size_t row_stride = (size_t)((W * 3 + 3) & ~3);
    size_t pixel_bytes = row_stride * (size_t)H;
    size_t file_size = 54 + pixel_bytes;

    uint8_t *bmp_buf = (uint8_t *)malloc(file_size);
    if (!bmp_buf) return -1;
    memset(bmp_buf, 0, file_size);

    /* 1. BITMAPFILEHEADER (14 bytes) */
    bmp_buf[0] = 'B';
    bmp_buf[1] = 'M';
    bmp_buf[2] = (uint8_t)(file_size & 0xFF);
    bmp_buf[3] = (uint8_t)((file_size >> 8) & 0xFF);
    bmp_buf[4] = (uint8_t)((file_size >> 16) & 0xFF);
    bmp_buf[5] = (uint8_t)((file_size >> 24) & 0xFF);
    bmp_buf[6] = 0; bmp_buf[7] = 0; /* Reserved */
    bmp_buf[8] = 0; bmp_buf[9] = 0;
    bmp_buf[10] = 54; bmp_buf[11] = 0; bmp_buf[12] = 0; bmp_buf[13] = 0; /* Offset to pixel array */

    /* 2. BITMAPINFOHEADER (40 bytes) */
    bmp_buf[14] = 40; bmp_buf[15] = 0; bmp_buf[16] = 0; bmp_buf[17] = 0; /* biSize */
    bmp_buf[18] = (uint8_t)(W & 0xFF);
    bmp_buf[19] = (uint8_t)((W >> 8) & 0xFF);
    bmp_buf[20] = (uint8_t)((W >> 16) & 0xFF);
    bmp_buf[21] = (uint8_t)((W >> 24) & 0xFF);
    bmp_buf[22] = (uint8_t)(H & 0xFF);
    bmp_buf[23] = (uint8_t)((H >> 8) & 0xFF);
    bmp_buf[24] = (uint8_t)((H >> 16) & 0xFF);
    bmp_buf[25] = (uint8_t)((H >> 24) & 0xFF);
    bmp_buf[26] = 1; bmp_buf[27] = 0;  /* biPlanes = 1 */
    bmp_buf[28] = 24; bmp_buf[29] = 0; /* biBitCount = 24 */
    bmp_buf[30] = 0; bmp_buf[31] = 0; bmp_buf[32] = 0; bmp_buf[33] = 0; /* biCompression = BI_RGB */
    bmp_buf[34] = (uint8_t)(pixel_bytes & 0xFF);
    bmp_buf[35] = (uint8_t)((pixel_bytes >> 8) & 0xFF);
    bmp_buf[36] = (uint8_t)((pixel_bytes >> 16) & 0xFF);
    bmp_buf[37] = (uint8_t)((pixel_bytes >> 24) & 0xFF);
    bmp_buf[38] = 0x13; bmp_buf[39] = 0x0B; bmp_buf[40] = 0; bmp_buf[41] = 0; /* 2835 ppm (~72 DPI) */
    bmp_buf[42] = 0x13; bmp_buf[43] = 0x0B; bmp_buf[44] = 0; bmp_buf[45] = 0;
    bmp_buf[46] = 0; bmp_buf[47] = 0; bmp_buf[48] = 0; bmp_buf[49] = 0; /* biClrUsed */
    bmp_buf[50] = 0; bmp_buf[51] = 0; bmp_buf[52] = 0; bmp_buf[53] = 0; /* biClrImportant */

    /* 3. Pixel Array (Bottom-up scanlines, BGR format) */
    uint8_t *dst = bmp_buf + 54;
    size_t pad_bytes = row_stride - ((size_t)W * 3);
    for (int y = H - 1; y >= 0; y--) {
        const uint8_t *src_row = canvas->pixels + ((size_t)y * (size_t)W * 3);
        for (int x = 0; x < W; x++) {
            uint8_t r = src_row[x * 3 + 0];
            uint8_t g = src_row[x * 3 + 1];
            uint8_t b = src_row[x * 3 + 2];
            *dst++ = b; /* BMP expects BGR */
            *dst++ = g;
            *dst++ = r;
        }
        for (size_t p = 0; p < pad_bytes; p++) {
            *dst++ = 0;
        }
    }

    int rc = atomic_write_file(file_path, bmp_buf, file_size);
    free(bmp_buf);
    return rc;
}

/* ========================================================================= */
/* Layout Engines: Feed Post & Story Visual Synthesizers                     */
/* ========================================================================= */

int canvas_render_post_layout(Canvas *canvas, const DbKnowledgeItem *item, AiAspectRatio ratio) {
    if (!canvas || !canvas->pixels) return -1;
    (void)ratio;

    const char *cat = (item && item->category[0]) ? item->category : "QUOTE";
    const char *title = (item && item->title[0]) ? item->title : "Inspirational Reflection";
    const char *author = (item && item->creator_author[0]) ? item->creator_author : "Family Notes";
    const char *body = (item && item->body_text[0]) ? item->body_text : "";

    AiColor top_col = {15, 23, 42};
    AiColor bot_col = {30, 27, 75};
    AiColor badge_col = {245, 158, 11};
    AiColor text_col = {241, 245, 249};
    AiColor shadow_col = {0, 0, 0};
    const char *badge_text = "[ CLASSIC SELECTION ]";

    if (strcmp(cat, "BOOK") == 0) {
        top_col = (AiColor){15, 23, 42};    /* Navy */
        bot_col = (AiColor){30, 27, 75};    /* Deep Indigo */
        badge_col = (AiColor){245, 158, 11};/* Gold */
        badge_text = "[ CLASSIC BOOK RECOMMENDATION ]";
    } else if (strcmp(cat, "MOVIE") == 0) {
        top_col = (AiColor){18, 18, 18};    /* Charcoal */
        bot_col = (AiColor){69, 10, 10};    /* Crimson */
        badge_col = (AiColor){239, 68, 68}; /* Vivid Red */
        badge_text = "[ MOVIE SPOTLIGHT ]";
    } else if (strcmp(cat, "RECIPE") == 0) {
        top_col = (AiColor){6, 78, 59};     /* Emerald */
        bot_col = (AiColor){120, 53, 15};   /* Ochre */
        badge_col = (AiColor){52, 211, 153};/* Fresh Green */
        badge_text = "[ FAMILY RECIPE ARCHIVE ]";
    } else {
        top_col = (AiColor){76, 29, 149};   /* Deep Violet */
        bot_col = (AiColor){190, 24, 93};   /* Sunset Pink */
        badge_col = (AiColor){251, 191, 36};/* Amber */
        badge_text = "[ WORDS OF WISDOM ]";
    }

    canvas_draw_gradient(canvas, top_col, bot_col);

    /* Decorative border */
    int margin = 50;
    int border_col_r = badge_col.r / 3;
    int border_col_g = badge_col.g / 3;
    int border_col_b = badge_col.b / 3;
    AiColor border_c = {(uint8_t)border_col_r, (uint8_t)border_col_g, (uint8_t)border_col_b};
    for (int x = margin; x < canvas->width - margin; x++) {
        size_t off1 = ((size_t)margin * (size_t)canvas->width + (size_t)x) * 3;
        size_t off2 = ((size_t)(canvas->height - margin) * (size_t)canvas->width + (size_t)x) * 3;
        canvas->pixels[off1 + 0] = border_c.r; canvas->pixels[off1 + 1] = border_c.g; canvas->pixels[off1 + 2] = border_c.b;
        canvas->pixels[off2 + 0] = border_c.r; canvas->pixels[off2 + 1] = border_c.g; canvas->pixels[off2 + 2] = border_c.b;
    }
    for (int y = margin; y < canvas->height - margin; y++) {
        size_t off1 = ((size_t)y * (size_t)canvas->width + (size_t)margin) * 3;
        size_t off2 = ((size_t)y * (size_t)canvas->width + (size_t)(canvas->width - margin)) * 3;
        canvas->pixels[off1 + 0] = border_c.r; canvas->pixels[off1 + 1] = border_c.g; canvas->pixels[off1 + 2] = border_c.b;
        canvas->pixels[off2 + 0] = border_c.r; canvas->pixels[off2 + 1] = border_c.g; canvas->pixels[off2 + 2] = border_c.b;
    }

    /* Badge */
    canvas_draw_text_centered(canvas, 120, badge_text, 3, badge_col);

    /* Title */
    int title_y = 220;
    title_y = canvas_draw_text_wrapped(canvas, 100, title_y, canvas->width - 200, title, 4, 16, text_col);

    /* Author / Creator */
    if (author && author[0]) {
        char by_line[256];
        snprintf(by_line, sizeof(by_line), "— %s —", author);
        canvas_draw_text_centered(canvas, title_y + 30, by_line, 3, badge_col);
        title_y += 100;
    }

    /* Excerpt / Body */
    if (body && body[0]) {
        canvas_draw_text_wrapped(canvas, 110, title_y + 20, canvas->width - 220, body, 3, 14, text_col);
    }

    /* Rating stars if movie */
    if (strcmp(cat, "MOVIE") == 0) {
        canvas_draw_text_centered(canvas, canvas->height - 220, "* * * * *", 4, badge_col);
    }

    /* CTA / Branding */
    canvas_draw_text_centered(canvas, canvas->height - 130, "[ TAP LINK IN BIO TO READ MORE ]", 2, badge_col);
    canvas_draw_text_with_shadow(canvas, 100, canvas->height - 90, "#familyreads #timelesswisdom", 2, text_col, shadow_col);

    return 0;
}

int canvas_render_story_layout(Canvas *canvas, const DbKnowledgeItem *item) {
    if (!canvas || !canvas->pixels) return -1;

    const char *cat = (item && item->category[0]) ? item->category : "QUOTE";
    const char *title = (item && item->title[0]) ? item->title : "Daily Inspiration";
    const char *author = (item && item->creator_author[0]) ? item->creator_author : "Family Circle";
    const char *body = (item && item->body_text[0]) ? item->body_text : "";

    AiColor top_col = {15, 23, 42};
    AiColor bot_col = {30, 27, 75};
    AiColor badge_col = {245, 158, 11};
    AiColor text_col = {255, 255, 255};
    const char *badge_text = "[ DAILY STORY ]";

    if (strcmp(cat, "BOOK") == 0) {
        top_col = (AiColor){15, 23, 42};
        bot_col = (AiColor){30, 27, 75};
        badge_col = (AiColor){245, 158, 11};
        badge_text = "[ CLASSIC BOOK RECOMMENDATION ]";
    } else if (strcmp(cat, "MOVIE") == 0) {
        top_col = (AiColor){18, 18, 18};
        bot_col = (AiColor){69, 10, 10};
        badge_col = (AiColor){239, 68, 68};
        badge_text = "[ MOVIE SPOTLIGHT ]";
    } else if (strcmp(cat, "RECIPE") == 0) {
        top_col = (AiColor){6, 78, 59};
        bot_col = (AiColor){120, 53, 15};
        badge_col = (AiColor){52, 211, 153};
        badge_text = "[ FAMILY RECIPE ARCHIVE ]";
    } else {
        top_col = (AiColor){76, 29, 149};
        bot_col = (AiColor){190, 24, 93};
        badge_col = (AiColor){251, 191, 36};
        badge_text = "[ WORDS OF WISDOM ]";
    }

    /* Ambient background gradient spans entire canvas 0..1920 */
    canvas_draw_gradient(canvas, top_col, bot_col);

    /*
     * STRICT STORY SAFE MARGIN INVARIANT (Feature 25):
     * Instagram top chrome: y = 0..249.
     * Instagram bottom chrome: y = 1671..1919.
     * All typography, cards, and text MUST be strictly inside y: 250..1670.
     */
    int safe_y_start = AI_STORY_SAFE_MARGIN_TOP; /* 250 */
    int safe_y_end = canvas->height - AI_STORY_SAFE_MARGIN_BOTTOM; /* 1670 */

    /* Inner card frame */
    int margin_x = 70;
    int cur_y = safe_y_start + 40; /* 290 */

    /* 1. Category Badge */
    canvas_draw_text_centered(canvas, cur_y, badge_text, 3, badge_col);
    cur_y += 90; /* 380 */

    /* 2. Quotation / Title */
    cur_y = canvas_draw_text_wrapped(canvas, margin_x + 20, cur_y, canvas->width - (margin_x * 2 + 40), title, 4, 18, text_col);
    cur_y += 30;

    /* 3. Author / Creator */
    if (author && author[0] && cur_y + 60 < safe_y_end - 200) {
        char by_line[256];
        snprintf(by_line, sizeof(by_line), "— %s —", author);
        canvas_draw_text_centered(canvas, cur_y, by_line, 3, badge_col);
        cur_y += 80;
    }

    /* 4. Body Excerpt */
    if (body && body[0] && cur_y + 100 < safe_y_end - 200) {
        cur_y = canvas_draw_text_wrapped(canvas, margin_x + 30, cur_y, canvas->width - (margin_x * 2 + 60), body, 3, 14, text_col);
        cur_y += 30;
    }

    /* 5. Rating or Highlight */
    if (strcmp(cat, "MOVIE") == 0 && cur_y + 60 < safe_y_end - 150) {
        canvas_draw_text_centered(canvas, cur_y + 20, "* * * * *", 4, badge_col);
    } else if (strcmp(cat, "BOOK") == 0 && cur_y + 60 < safe_y_end - 150) {
        canvas_draw_text_centered(canvas, cur_y + 20, "[ FREE PUBLIC DOMAIN EDITION ]", 2, badge_col);
    }

    /* 6. Call To Action (Clamped strictly inside safe zone: 1540 < 1670) */
    int cta_y = safe_y_end - 120; /* 1550 */
    canvas_draw_text_centered(canvas, cta_y, "[ SWIPE UP TO JOIN DISCUSSION ]", 3, badge_col);
    canvas_draw_text_centered(canvas, cta_y + 40, "#familychat #dailyupdate #instagramstory", 2, text_col);

    return 0;
}

/* ========================================================================= */
/* Feature 22: Concept & Caption Prompt Synthesizer                          */
/* ========================================================================= */

const char *ai_aspect_ratio_to_str(AiAspectRatio ratio) {
    switch (ratio) {
        case AI_RATIO_1_1:  return "1:1";
        case AI_RATIO_4_5:  return "4:5";
        case AI_RATIO_9_16: return "9:16";
        default:            return "1:1";
    }
}

int ai_aspect_ratio_from_str(const char *str, AiAspectRatio *out_ratio) {
    if (!str || !out_ratio) return -1;
    if (strcmp(str, "1:1") == 0) {
        *out_ratio = AI_RATIO_1_1;
        return 0;
    } else if (strcmp(str, "4:5") == 0) {
        *out_ratio = AI_RATIO_4_5;
        return 0;
    } else if (strcmp(str, "9:16") == 0) {
        *out_ratio = AI_RATIO_9_16;
        return 0;
    }
    return -1;
}

int ai_validate_hashtags(const char *hashtags_str, int *out_count) {
    if (out_count) *out_count = 0;
    if (!hashtags_str || hashtags_str[0] == '\0') return -1;

    int count = 0;
    const char *p = hashtags_str;

    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\n') p++;
        if (!*p) break;

        /* Must start with '#' */
        if (*p != '#') return -1;

        p++;
        size_t tag_len = 0;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n') {
            if (*p == '#') return -1; /* No duplicate # inside a single tag */
            tag_len++;
            p++;
        }
        if (tag_len == 0) return -1; /* Empty tag "#" is invalid */
        count++;
    }

    if (out_count) *out_count = count;
    if (count < AI_MIN_HASHTAG_COUNT || count > AI_MAX_HASHTAG_COUNT) {
        return -1;
    }
    return 0;
}

int ai_prompt_build(const DbKnowledgeItem *item,
                    AiAspectRatio ratio,
                    const char *extra_instructions,
                    char *out_prompt,
                    size_t prompt_cap) {
    if (!out_prompt || prompt_cap == 0) return -1;

    const char *cat = (item && item->category[0]) ? item->category : "QUOTE";
    const char *title = (item && item->title[0]) ? item->title : "Thought of the day";
    const char *author = (item && item->creator_author[0]) ? item->creator_author : "Unknown";
    const char *body = (item && item->body_text[0]) ? item->body_text : "";
    const char *ratio_str = ai_aspect_ratio_to_str(ratio);
    const char *media_type = (ratio == AI_RATIO_9_16) ? "STORY" : "FEED_POST";

    snprintf(out_prompt, prompt_cap,
             "You are a professional social media content strategist for an Instagram business and family account.\n"
             "Synthesize an engaging %s concept (aspect ratio: %s) based on the following knowledge base record:\n"
             "- Category: %s\n"
             "- Title: %s\n"
             "- Author/Creator: %s\n"
             "- Details: %s\n"
             "%s%s"
             "\n"
             "REQUIREMENTS:\n"
             "1. Hook: Under 125 characters, highly engaging before the Instagram caption fold.\n"
             "2. Caption: Warm, thoughtful family-friendly narrative summarizing the note.\n"
             "3. Call-to-Action (CTA): Clear prompt asking followers/family to comment, save, or share.\n"
             "4. Hashtags: Strictly between 5 and 15 relevant hashtags starting with '#'.\n"
             "5. Image Prompt: Detailed visual prompt for generative AI.\n"
             "6. Overlay Text: Short punchy text snippet for graphic overlay.\n"
             "\n"
             "OUTPUT STRICT JSON ONLY (no markdown formatting, no code fences):\n"
             "{\n"
             "  \"media_type\": \"%s\",\n"
             "  \"aspect_ratio\": \"%s\",\n"
             "  \"caption\": \"<Full caption text including hook and CTA>\",\n"
             "  \"hook\": \"<Hook <125 chars>\",\n"
             "  \"call_to_action\": \"<CTA string>\",\n"
             "  \"hashtags\": [\"#tag1\", \"#tag2\", \"#tag3\", \"#tag4\", \"#tag5\"],\n"
             "  \"image_prompt\": \"<Detailed prompt for image generator>\",\n"
             "  \"overlay_text\": \"<Short overlay text>\"\n"
             "}",
             media_type, ratio_str, cat, title, author, body,
             extra_instructions ? "Additional instructions: " : "",
             extra_instructions ? extra_instructions : "",
             media_type, ratio_str);

    return 0;
}

int ai_prompt_synthesize_local(const DbKnowledgeItem *item,
                               AiAspectRatio ratio,
                               AiPromptResult *out_result) {
    if (!out_result) return -1;
    memset(out_result, 0, sizeof(*out_result));

    const char *cat = (item && item->category[0]) ? item->category : "QUOTE";
    const char *title = (item && item->title[0]) ? item->title : "Timeless Reflection";
    const char *author = (item && item->creator_author[0]) ? item->creator_author : "Family Notes";
    const char *body = (item && item->body_text[0]) ? item->body_text : "";

    safe_str_copy(out_result->media_type, (ratio == AI_RATIO_9_16) ? "STORY" : "FEED_POST", sizeof(out_result->media_type));
    safe_str_copy(out_result->aspect_ratio, ai_aspect_ratio_to_str(ratio), sizeof(out_result->aspect_ratio));

    if (strcmp(cat, "BOOK") == 0) {
        safe_str_copy(out_result->hook, "Looking for your next great read? Dive into timeless classic literature.", sizeof(out_result->hook));
        safe_str_copy(out_result->call_to_action, "Save this post and comment your favorite classic book below!", sizeof(out_result->call_to_action));
        safe_str_copy(out_result->hashtags, "#classicbooks #literature #familyreads #readingcommunity #bookrecommendation #bibliophile #bookstagram", sizeof(out_result->hashtags));
        safe_str_copy(out_result->image_prompt, "Vintage candlelit library desk with antique open book, warm chiaroscuro light", sizeof(out_result->image_prompt));
        safe_str_copy(out_result->overlay_text, title, sizeof(out_result->overlay_text));

        const char *desc = body[0] ? body : "A masterpiece that continues to inspire readers across generations.";
        snprintf(out_result->caption, sizeof(out_result->caption),
                 "%.120s\n\n'%.120s' by %.100s.\n\n%.800s\n\nAvailable now on Google Play Books. %.150s\n\n%.400s",
                 out_result->hook, title, author, desc,
                 out_result->call_to_action, out_result->hashtags);
    } else if (strcmp(cat, "MOVIE") == 0) {
        safe_str_copy(out_result->hook, "Movie night recommendation you won't want to miss this weekend!", sizeof(out_result->hook));
        safe_str_copy(out_result->call_to_action, "Drop your review or next movie suggestion in the comments!", sizeof(out_result->call_to_action));
        safe_str_copy(out_result->hashtags, "#movienight #cinematography #filmreview #movierecommendation #mustwatch #filmbuff #cinema", sizeof(out_result->hashtags));
        safe_str_copy(out_result->image_prompt, "Cinematic atmospheric film still, high contrast dramatic lighting", sizeof(out_result->image_prompt));
        safe_str_copy(out_result->overlay_text, title, sizeof(out_result->overlay_text));

        const char *desc = body[0] ? body : "A cinematic triumph with compelling storytelling and unforgettable visuals.";
        snprintf(out_result->caption, sizeof(out_result->caption),
                 "%.120s\n\n'%.120s' (%.100s).\n\n%.800s\n\n%.150s\n\n%.400s",
                 out_result->hook, title, author, desc,
                 out_result->call_to_action, out_result->hashtags);
    } else if (strcmp(cat, "RECIPE") == 0) {
        safe_str_copy(out_result->hook, "Craving comfort food? This family recipe hits the spot every single time.", sizeof(out_result->hook));
        safe_str_copy(out_result->call_to_action, "Bookmark this recipe and tag our family kitchen when you try it!", sizeof(out_result->call_to_action));
        safe_str_copy(out_result->hashtags, "#familyrecipe #homecooking #comfortfood #recipeshare #delicious #foodie #cookingathome", sizeof(out_result->hashtags));
        safe_str_copy(out_result->image_prompt, "Rustic kitchen tabletop with freshly cooked artisanal dish, warm soft daylight", sizeof(out_result->image_prompt));
        safe_str_copy(out_result->overlay_text, title, sizeof(out_result->overlay_text));

        const char *desc = body[0] ? body : "A heartwarming recipe crafted with love, perfect for dinners and gatherings.";
        snprintf(out_result->caption, sizeof(out_result->caption),
                 "%.120s\n\n'%.120s'.\n\n%.800s\n\n%.150s\n\n%.400s",
                 out_result->hook, title, desc,
                 out_result->call_to_action, out_result->hashtags);
    } else {
        safe_str_copy(out_result->hook, "Words of timeless wisdom to pause and reflect on today.", sizeof(out_result->hook));
        safe_str_copy(out_result->call_to_action, "Share this wisdom with someone who needs to hear it today.", sizeof(out_result->call_to_action));
        safe_str_copy(out_result->hashtags, "#wordsofwisdom #dailyquote #inspiration #mindfulness #reflection #quoteoftheday #thoughtfortoday", sizeof(out_result->hashtags));
        safe_str_copy(out_result->image_prompt, "Minimalist serene abstract landscape with golden hour light", sizeof(out_result->image_prompt));
        safe_str_copy(out_result->overlay_text, title, sizeof(out_result->overlay_text));

        const char *desc = body[0] ? body : "Take a moment to let this truth sink into your day.";
        snprintf(out_result->caption, sizeof(out_result->caption),
                 "%.120s\n\n\"%.120s\"\n— %.100s\n\n%.800s\n\n%.150s\n\n%.400s",
                 out_result->hook, title, author, desc,
                 out_result->call_to_action, out_result->hashtags);
    }

    ai_validate_hashtags(out_result->hashtags, &out_result->hashtag_count);
    return 0;
}

/* Helper to extract a string value for a key in a simple JSON string */
static bool json_extract_field(const char *json, const char *key, char *out_val, size_t max_len) {
    if (!json || !key || !out_val || max_len == 0) return false;
    out_val[0] = '\0';

    char search_pattern[128];
    snprintf(search_pattern, sizeof(search_pattern), "\"%s\"", key);
    const char *pos = strstr(json, search_pattern);
    if (!pos) return false;

    pos += strlen(search_pattern);
    while (*pos == ' ' || *pos == '\t' || *pos == '\r' || *pos == '\n' || *pos == ':') pos++;

    if (*pos != '\"') return false;
    pos++; /* skip open quote */

    size_t idx = 0;
    while (*pos && idx + 1 < max_len) {
        if (*pos == '\\' && *(pos + 1)) {
            pos++;
            if (*pos == '\"') out_val[idx++] = '\"';
            else if (*pos == '\\') out_val[idx++] = '\\';
            else if (*pos == 'n') out_val[idx++] = '\n';
            else if (*pos == 'r') out_val[idx++] = '\r';
            else if (*pos == 't') out_val[idx++] = '\t';
            else out_val[idx++] = *pos;
            pos++;
        } else if (*pos == '\"') {
            break;
        } else {
            out_val[idx++] = *pos++;
        }
    }
    out_val[idx] = '\0';
    return true;
}

int ai_prompt_parse_json(const char *json_str, AiPromptResult *out_result) {
    if (!json_str || !out_result) return -1;
    memset(out_result, 0, sizeof(*out_result));

    /* Skip markdown code blocks if present (e.g. ```json ... ```) */
    const char *src = json_str;
    const char *fence = strstr(src, "```");
    if (fence) {
        const char *after_fence = fence + 3;
        while (*after_fence && *after_fence != '\n') after_fence++;
        if (*after_fence == '\n') after_fence++;
        src = after_fence;
    }

    /* Locate outer JSON object '{' */
    const char *json_start = strchr(src, '{');
    if (!json_start) return -1;

    /* Extract fields */
    json_extract_field(json_start, "media_type", out_result->media_type, sizeof(out_result->media_type));
    json_extract_field(json_start, "aspect_ratio", out_result->aspect_ratio, sizeof(out_result->aspect_ratio));
    json_extract_field(json_start, "caption", out_result->caption, sizeof(out_result->caption));
    json_extract_field(json_start, "hook", out_result->hook, sizeof(out_result->hook));
    json_extract_field(json_start, "call_to_action", out_result->call_to_action, sizeof(out_result->call_to_action));
    json_extract_field(json_start, "image_prompt", out_result->image_prompt, sizeof(out_result->image_prompt));
    json_extract_field(json_start, "overlay_text", out_result->overlay_text, sizeof(out_result->overlay_text));

    /* Extract hashtags: could be JSON array ["#tag1", "#tag2"] or string */
    const char *tag_key = strstr(json_start, "\"hashtags\"");
    if (tag_key) {
        const char *bracket = strchr(tag_key, '[');
        const char *quote = strchr(tag_key, '\"');
        /* Determine if array or string */
        const char *colon = strchr(tag_key + 10, ':');
        if (colon) {
            const char *val_start = colon + 1;
            while (*val_start == ' ' || *val_start == '\t' || *val_start == '\r' || *val_start == '\n') val_start++;
            if (*val_start == '[') {
                /* Array of strings */
                char combined_tags[AI_MAX_HASHTAGS_LEN] = {0};
                size_t comb_len = 0;
                const char *p = val_start + 1;
                while (*p && *p != ']') {
                    if (*p == '\"') {
                        p++;
                        char one_tag[64] = {0};
                        size_t tlen = 0;
                        while (*p && *p != '\"' && tlen + 1 < sizeof(one_tag)) {
                            one_tag[tlen++] = *p++;
                        }
                        if (*p == '\"') p++;

                        if (one_tag[0] == '#') {
                            if (comb_len > 0 && comb_len + 1 < sizeof(combined_tags)) {
                                combined_tags[comb_len++] = ' ';
                            }
                            safe_str_copy(combined_tags + comb_len, one_tag, sizeof(combined_tags) - comb_len);
                            comb_len += strlen(one_tag);
                        }
                    } else {
                        p++;
                    }
                }
                safe_str_copy(out_result->hashtags, combined_tags, sizeof(out_result->hashtags));
            } else if (*val_start == '\"') {
                json_extract_field(json_start, "hashtags", out_result->hashtags, sizeof(out_result->hashtags));
            }
        }
        (void)bracket; (void)quote;
    }

    /* Ensure hashtags count is between 5 and 15 (auto-enrich if below 5) */
    int count = 0;
    if (ai_validate_hashtags(out_result->hashtags, &count) != 0 || count < AI_MIN_HASHTAG_COUNT) {
        const char *fallback_tags[] = {
            "#classicbooks", "#readingcommunity", "#timelesswisdom",
            "#familyreads", "#bookrecommendation", "#inspiration", "#dailyreading"
        };
        for (size_t i = 0; i < 7 && count < AI_MIN_HASHTAG_COUNT; i++) {
            if (!strstr(out_result->hashtags, fallback_tags[i])) {
                size_t cur_len = strlen(out_result->hashtags);
                if (cur_len > 0 && cur_len + 1 < sizeof(out_result->hashtags)) {
                    out_result->hashtags[cur_len++] = ' ';
                    out_result->hashtags[cur_len] = '\0';
                }
                safe_str_copy(out_result->hashtags + cur_len, fallback_tags[i], sizeof(out_result->hashtags) - cur_len);
                count++;
            }
        }
    }
    ai_validate_hashtags(out_result->hashtags, &out_result->hashtag_count);

    if (out_result->media_type[0] == '\0') {
        safe_str_copy(out_result->media_type, "FEED_POST", sizeof(out_result->media_type));
    }
    if (out_result->aspect_ratio[0] == '\0') {
        safe_str_copy(out_result->aspect_ratio, "1:1", sizeof(out_result->aspect_ratio));
    }
    return 0;
}

/* ========================================================================= */
/* Feature 23: Native HTTP AI REST Client (Gemini & OpenAI)                  */
/* ========================================================================= */

int ai_client_init(AiClient *client, const AppConfig *cfg) {
    if (!client || !cfg) return -1;
    memset(client, 0, sizeof(*client));

    safe_str_copy(client->gemini_api_key, cfg->gemini_api_key, sizeof(client->gemini_api_key));
    safe_str_copy(client->gemini_model, cfg->gemini_model[0] ? cfg->gemini_model : "gemini-1.5-flash", sizeof(client->gemini_model));
    safe_str_copy(client->gemini_api_base_url, cfg->gemini_api_base_url[0] ? cfg->gemini_api_base_url : "https://generativelanguage.googleapis.com", sizeof(client->gemini_api_base_url));
    safe_str_copy(client->image_gen_api_url, cfg->image_gen_api_url[0] ? cfg->image_gen_api_url : "https://api.openai.com/v1/images/generations", sizeof(client->image_gen_api_url));
    safe_str_copy(client->image_gen_api_key, cfg->image_gen_api_key, sizeof(client->image_gen_api_key));
    safe_str_copy(client->image_gen_model, cfg->image_gen_model[0] ? cfg->image_gen_model : "dall-e-3", sizeof(client->image_gen_model));

    client->mock_mode = (cfg->ai_mock_mode || cfg->mock_external_apis);
    client->mock_port = cfg->mock_server_port;
    safe_str_copy(client->mock_host, cfg->mock_server_host[0] ? cfg->mock_server_host : "127.0.0.1", sizeof(client->mock_host));

    client->max_retries = 3;
    client->initial_backoff_ms = client->mock_mode ? 1 : 500;
    client->max_backoff_ms = client->mock_mode ? 10 : 8000;
    client->timeout_sec = 30;

    return 0;
}

int ai_client_cleanup(AiClient *client) {
    if (!client) return -1;
    memset(client, 0, sizeof(*client));
    return 0;
}

typedef struct {
    char   *data;
    size_t  size;
} HttpResponseBuffer;

static size_t http_write_cb(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t total = size * nmemb;
    HttpResponseBuffer *buf = (HttpResponseBuffer *)userp;
    char *new_ptr = (char *)realloc(buf->data, buf->size + total + 1);
    if (!new_ptr) return 0;

    buf->data = new_ptr;
    memcpy(buf->data + buf->size, contents, total);
    buf->size += total;
    buf->data[buf->size] = '\0';
    return total;
}

int ai_query_text(const AiClient *client,
                  const char *prompt,
                  char *out_json,
                  size_t max_len) {
    if (!client || !prompt || !out_json || max_len == 0) return -1;
    out_json[0] = '\0';

    char url[512];
    if (client->mock_mode && client->mock_port > 0) {
        snprintf(url, sizeof(url), "http://%s:%d/v1beta/models/%s:generateContent",
                 client->mock_host, client->mock_port, client->gemini_model);
    } else {
        snprintf(url, sizeof(url), "%s/v1beta/models/%s:generateContent?key=%s",
                 client->gemini_api_base_url, client->gemini_model, client->gemini_api_key);
    }

    /* Build Gemini JSON request body */
    size_t body_cap = strlen(prompt) * 2 + 512;
    char *request_body = (char *)malloc(body_cap);
    if (!request_body) return -1;

    /* Escape quotes in prompt */
    char *escaped_prompt = (char *)malloc(strlen(prompt) * 2 + 1);
    if (!escaped_prompt) {
        free(request_body);
        return -1;
    }
    size_t ep_idx = 0;
    for (size_t i = 0; prompt[i] != '\0'; i++) {
        if (prompt[i] == '\"' || prompt[i] == '\\') {
            escaped_prompt[ep_idx++] = '\\';
        }
        escaped_prompt[ep_idx++] = prompt[i];
    }
    escaped_prompt[ep_idx] = '\0';

    snprintf(request_body, body_cap,
             "{\"contents\":[{\"parts\":[{\"text\":\"%s\"}]}]}",
             escaped_prompt);
    free(escaped_prompt);

    int success = -1;
    int attempt = 0;

    while (attempt <= client->max_retries) {
        CURL *curl = curl_easy_init();
        if (!curl) {
            attempt++;
            continue;
        }

        HttpResponseBuffer resp_buf = {NULL, 0};
        struct curl_slist *headers = NULL;
        headers = curl_slist_append(headers, "Content-Type: application/json");

        curl_easy_setopt(curl, CURLOPT_URL, url);
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, request_body);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&resp_buf);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)client->timeout_sec);

        CURLcode res = curl_easy_perform(curl);
        long http_code = 0;
        if (res == CURLE_OK) {
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        }

        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);

        if (res == CURLE_OK && http_code == 200 && resp_buf.data) {
            /* Look for candidate text */
            const char *text_key = strstr(resp_buf.data, "\"text\":");
            if (text_key) {
                const char *val_start = strchr(text_key + 7, '\"');
                if (val_start) {
                    val_start++;
                    size_t out_idx = 0;
                    while (*val_start && out_idx + 1 < max_len) {
                        if (*val_start == '\\' && *(val_start + 1)) {
                            val_start++;
                            if (*val_start == '\"') out_json[out_idx++] = '\"';
                            else if (*val_start == '\\') out_json[out_idx++] = '\\';
                            else if (*val_start == 'n') out_json[out_idx++] = '\n';
                            else out_json[out_idx++] = *val_start;
                            val_start++;
                        } else if (*val_start == '\"') {
                            break;
                        } else {
                            out_json[out_idx++] = *val_start++;
                        }
                    }
                    out_json[out_idx] = '\0';
                } else {
                    safe_str_copy(out_json, resp_buf.data, max_len);
                }
            } else {
                safe_str_copy(out_json, resp_buf.data, max_len);
            }
            free(resp_buf.data);
            success = 0;
            break;
        }

        if (resp_buf.data) free(resp_buf.data);

        /* Exponential backoff with full jitter on HTTP 429 or 5xx */
        if (res != CURLE_OK || http_code == 429 || (http_code >= 500 && http_code <= 599)) {
            attempt++;
            if (attempt <= client->max_retries) {
                int base_delay = client->initial_backoff_ms * (1 << attempt);
                if (base_delay > client->max_backoff_ms) base_delay = client->max_backoff_ms;
                int jitter_delay = (base_delay > 0) ? (rand() % base_delay + 1) : 1;
                usleep(jitter_delay * 1000);
            }
        } else {
            /* Non-retryable error (e.g. 400, 401, 403, 404) */
            break;
        }
    }

    free(request_body);
    return success;
}

int ai_query_image(const AiClient *client,
                   const char *image_prompt,
                   AiAspectRatio ratio,
                   char *out_image_url_or_b64,
                   size_t max_len) {
    if (!client || !image_prompt || !out_image_url_or_b64 || max_len == 0) return -1;
    out_image_url_or_b64[0] = '\0';
    (void)ratio;

    char url[512];
    if (client->mock_mode && client->mock_port > 0) {
        snprintf(url, sizeof(url), "http://%s:%d/v1/images/generations",
                 client->mock_host, client->mock_port);
    } else {
        safe_str_copy(url, client->image_gen_api_url, sizeof(url));
    }

    size_t body_cap = strlen(image_prompt) * 2 + 512;
    char *request_body = (char *)malloc(body_cap);
    if (!request_body) return -1;

    snprintf(request_body, body_cap,
             "{\"model\":\"%s\",\"prompt\":\"%s\",\"n\":1,\"size\":\"1024x1024\",\"response_format\":\"url\"}",
             client->image_gen_model, image_prompt);

    int success = -1;
    int attempt = 0;

    while (attempt <= client->max_retries) {
        CURL *curl = curl_easy_init();
        if (!curl) {
            attempt++;
            continue;
        }

        HttpResponseBuffer resp_buf = {NULL, 0};
        struct curl_slist *headers = NULL;
        headers = curl_slist_append(headers, "Content-Type: application/json");
        if (client->image_gen_api_key[0]) {
            char auth_hdr[256];
            snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s", client->image_gen_api_key);
            headers = curl_slist_append(headers, auth_hdr);
        }

        curl_easy_setopt(curl, CURLOPT_URL, url);
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, request_body);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&resp_buf);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)client->timeout_sec);

        CURLcode res = curl_easy_perform(curl);
        long http_code = 0;
        if (res == CURLE_OK) {
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        }

        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);

        if (res == CURLE_OK && http_code == 200 && resp_buf.data) {
            /* Try extracting "url" or "b64_json" */
            if (!json_extract_field(resp_buf.data, "url", out_image_url_or_b64, max_len)) {
                json_extract_field(resp_buf.data, "b64_json", out_image_url_or_b64, max_len);
            }
            free(resp_buf.data);
            success = 0;
            break;
        }

        if (resp_buf.data) free(resp_buf.data);

        if (res != CURLE_OK || http_code == 429 || (http_code >= 500 && http_code <= 599)) {
            attempt++;
            if (attempt <= client->max_retries) {
                int base_delay = client->initial_backoff_ms * (1 << attempt);
                if (base_delay > client->max_backoff_ms) base_delay = client->max_backoff_ms;
                int jitter_delay = (base_delay > 0) ? (rand() % base_delay + 1) : 1;
                usleep(jitter_delay * 1000);
            }
        } else {
            break;
        }
    }

    free(request_body);
    return success;
}

/* ========================================================================= */
/* Feature 27: Asset Storage & SQLite Draft FSM                              */
/* ========================================================================= */

int ai_create_draft(Database *db,
                    const char *draft_type,
                    const char *aspect_ratio,
                    const char *caption,
                    const char *hashtags,
                    const char *media_path,
                    int64_t knowledge_item_id,
                    int64_t *out_draft_id) {
    if (!db || !draft_type || !aspect_ratio || !caption || !media_path) return -1;

    DbDraft draft;
    memset(&draft, 0, sizeof(draft));
    safe_str_copy(draft.draft_type, draft_type, sizeof(draft.draft_type));
    /*
     * INVARIANT: Zero auto-publish.
     * All newly created drafts MUST be initialized to 'PENDING_APPROVAL'.
     */
    safe_str_copy(draft.state, "PENDING_APPROVAL", sizeof(draft.state));
    safe_str_copy(draft.aspect_ratio, aspect_ratio, sizeof(draft.aspect_ratio));
    safe_str_copy(draft.caption, caption, sizeof(draft.caption));
    safe_str_copy(draft.hashtags, hashtags ? hashtags : "", sizeof(draft.hashtags));
    safe_str_copy(draft.media_path, media_path, sizeof(draft.media_path));
    draft.knowledge_item_id = knowledge_item_id;
    draft.created_at = (int64_t)time(NULL);

    return db_draft_create(db, &draft, out_draft_id);
}

int media_preview_get_info(const char *media_path,
                           size_t *out_size,
                           char *out_mime,
                           size_t mime_cap) {
    if (!media_path || !out_size || !out_mime || mime_cap == 0) return -1;
    *out_size = 0;
    out_mime[0] = '\0';

    struct stat st;
    if (stat(media_path, &st) != 0) return -1;
    *out_size = (size_t)st.st_size;

    FILE *f = fopen(media_path, "rb");
    if (!f) return -1;

    uint8_t magic[4] = {0};
    size_t read_bytes = fread(magic, 1, 4, f);
    fclose(f);

    if (read_bytes >= 2 && magic[0] == 'B' && magic[1] == 'M') {
        safe_str_copy(out_mime, "image/bmp", mime_cap);
    } else if (read_bytes >= 2 && magic[0] == 0xFF && magic[1] == 0xD8) {
        safe_str_copy(out_mime, "image/jpeg", mime_cap);
    } else if (read_bytes >= 4 && magic[0] == 0x89 && magic[1] == 'P' && magic[2] == 'N' && magic[3] == 'G') {
        safe_str_copy(out_mime, "image/png", mime_cap);
    } else {
        safe_str_copy(out_mime, "application/octet-stream", mime_cap);
    }
    return 0;
}

int media_preview_read(const char *media_path,
                       uint8_t *out_buffer,
                       size_t buffer_cap,
                       size_t *out_read_len) {
    if (!media_path || !out_buffer || buffer_cap == 0 || !out_read_len) return -1;
    *out_read_len = 0;

    FILE *f = fopen(media_path, "rb");
    if (!f) return -1;

    size_t n = fread(out_buffer, 1, buffer_cap, f);
    fclose(f);
    *out_read_len = n;
    return 0;
}

int media_preview_delete(const char *media_path) {
    if (!media_path || media_path[0] == '\0') return -1;
    return unlink(media_path);
}

/* ========================================================================= */
/* High-Level Visual Generators                                              */
/* ========================================================================= */

int ai_generate_feed_post(const AppConfig *cfg,
                          Database *db,
                          const DbKnowledgeItem *item,
                          AiAspectRatio ratio,
                          DbDraft *out_draft) {
    if (!cfg || !db) return -1;
    if (ratio != AI_RATIO_1_1 && ratio != AI_RATIO_4_5) {
        ratio = AI_RATIO_1_1;
    }

    AiPromptResult res;
    int rc = -1;

    if (cfg->ai_mock_mode || cfg->mock_external_apis) {
        rc = ai_prompt_synthesize_local(item, ratio, &res);
    } else {
        AiClient client;
        if (ai_client_init(&client, cfg) == 0) {
            char prompt[AI_MAX_PROMPT_LEN];
            ai_prompt_build(item, ratio, NULL, prompt, sizeof(prompt));
            char json_out[AI_MAX_CAPTION_LEN * 2];
            if (ai_query_text(&client, prompt, json_out, sizeof(json_out)) == 0) {
                rc = ai_prompt_parse_json(json_out, &res);
            }
            ai_client_cleanup(&client);
        }
        if (rc != 0) {
            rc = ai_prompt_synthesize_local(item, ratio, &res);
        }
    }

    if (rc != 0) return -1;

    int W = (ratio == AI_RATIO_4_5) ? AI_FEED_PORTRAIT_W : AI_FEED_SQUARE_W;
    int H = (ratio == AI_RATIO_4_5) ? AI_FEED_PORTRAIT_H : AI_FEED_SQUARE_H;
    const char *ratio_str = ai_aspect_ratio_to_str(ratio);

    Canvas canvas;
    if (canvas_create(&canvas, W, H) != 0) return -1;
    canvas_render_post_layout(&canvas, item, ratio);

    /* Ensure storage directory exists */
    const char *storage_dir = cfg->media_storage_dir[0] ? cfg->media_storage_dir : "data/media";
    mkdir("data", 0755);
    mkdir(storage_dir, 0755);

    char file_path[512];
    int64_t item_id = item ? item->id : 0;
    int64_t now = (int64_t)time(NULL);
    snprintf(file_path, sizeof(file_path), "%s/draft_post_%ld_%ld_%s.bmp",
             storage_dir, (long)item_id, (long)now, (ratio == AI_RATIO_4_5) ? "4x5" : "1x1");

    if (canvas_save_bmp(&canvas, file_path) != 0) {
        canvas_free(&canvas);
        return -1;
    }
    canvas_free(&canvas);

    int64_t draft_id = 0;
    if (ai_create_draft(db, "POST", ratio_str, res.caption, res.hashtags, file_path, item_id, &draft_id) != 0) {
        return -1;
    }

    if (out_draft) {
        return db_draft_get_by_id(db, draft_id, out_draft);
    }
    return 0;
}

int ai_generate_story(const AppConfig *cfg,
                      Database *db,
                      const DbKnowledgeItem *item,
                      DbDraft *out_draft) {
    if (!cfg || !db) return -1;

    AiPromptResult res;
    int rc = -1;

    if (cfg->ai_mock_mode || cfg->mock_external_apis) {
        rc = ai_prompt_synthesize_local(item, AI_RATIO_9_16, &res);
    } else {
        AiClient client;
        if (ai_client_init(&client, cfg) == 0) {
            char prompt[AI_MAX_PROMPT_LEN];
            ai_prompt_build(item, AI_RATIO_9_16, NULL, prompt, sizeof(prompt));
            char json_out[AI_MAX_CAPTION_LEN * 2];
            if (ai_query_text(&client, prompt, json_out, sizeof(json_out)) == 0) {
                rc = ai_prompt_parse_json(json_out, &res);
            }
            ai_client_cleanup(&client);
        }
        if (rc != 0) {
            rc = ai_prompt_synthesize_local(item, AI_RATIO_9_16, &res);
        }
    }

    if (rc != 0) return -1;

    Canvas canvas;
    if (canvas_create(&canvas, AI_STORY_W, AI_STORY_H) != 0) return -1;
    canvas_render_story_layout(&canvas, item);

    const char *storage_dir = cfg->media_storage_dir[0] ? cfg->media_storage_dir : "data/media";
    mkdir("data", 0755);
    mkdir(storage_dir, 0755);

    char file_path[512];
    int64_t item_id = item ? item->id : 0;
    int64_t now = (int64_t)time(NULL);
    snprintf(file_path, sizeof(file_path), "%s/draft_story_%ld_%ld_9x16.bmp",
             storage_dir, (long)item_id, (long)now);

    if (canvas_save_bmp(&canvas, file_path) != 0) {
        canvas_free(&canvas);
        return -1;
    }
    canvas_free(&canvas);

    int64_t draft_id = 0;
    if (ai_create_draft(db, "STORY", "9:16", res.caption, res.hashtags, file_path, item_id, &draft_id) != 0) {
        return -1;
    }

    if (out_draft) {
        return db_draft_get_by_id(db, draft_id, out_draft);
    }
    return 0;
}
