/**
 * @file knowledge_extractor.c
 * @brief Structured Knowledge Classifier & Entity Extraction Implementation.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "knowledge_extractor.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

/* Helper: safe bounded string copy with guaranteed null-termination */
static void safe_copy(char *dst, const char *src, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (src[i] != '\0' && i + 1 < dst_cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

/* Helper: trim leading and trailing whitespace, surrounding quotes, and punctuation */
static void clean_field(const char *src, char *dst, size_t dst_cap) {
    if (!src || !dst || dst_cap == 0) return;
    dst[0] = '\0';

    const char *start = src;
    while (*start && (isspace((unsigned char)*start) || *start == '"' || *start == '\'')) {
        start++;
    }

    if (*start == '\0') {
        return;
    }

    const char *end = start + strlen(start) - 1;
    while (end > start && (isspace((unsigned char)*end) ||
                           *end == '"' || *end == '\'' ||
                           *end == '?' || *end == '!' || *end == '.' || *end == ',')) {
        end--;
    }

    size_t len = (size_t)(end - start + 1);
    if (len >= dst_cap) {
        len = dst_cap - 1;
    }
    memcpy(dst, start, len);
    dst[len] = '\0';
}

static const char *find_case_insensitive(const char *haystack, const char *needle) {
    if (!haystack || !needle) return NULL;
    size_t nlen = strlen(needle);
    if (nlen == 0) return haystack;

    for (const char *h = haystack; *h != '\0'; h++) {
        if (strncasecmp(h, needle, nlen) == 0) {
            return h;
        }
    }
    return NULL;
}

int knowledge_extractor_classify(const char *raw_text,
                                 const char *sender_id,
                                 const char *message_id,
                                 ExtractedKnowledge *out_item) {
    if (!raw_text || !out_item) {
        return -1;
    }
    memset(out_item, 0, sizeof(*out_item));

    if (sender_id) {
        safe_copy(out_item->recommender, sender_id, sizeof(out_item->recommender));
    }
    if (message_id) {
        safe_copy(out_item->source_message_id, message_id, sizeof(out_item->source_message_id));
    }
    safe_copy(out_item->source_type, "INSTAGRAM_DM", sizeof(out_item->source_type));

    /* --------------------------------------------------------------------- */
    /* 1. Category QUOTE                                                     */
    /* --------------------------------------------------------------------- */
    const char *quote_tag = find_case_insensitive(raw_text, "quote:");
    if (!quote_tag) {
        quote_tag = find_case_insensitive(raw_text, "quote ");
    }

    const char *dash = NULL;
    if (quote_tag) {
        dash = strstr(quote_tag, " - ");
        if (!dash) dash = strstr(quote_tag, " — ");
        if (!dash) dash = strstr(quote_tag, " -- ");
        if (!dash) dash = strstr(quote_tag, "- ");
    } else {
        /* Check for quoted string followed by dash */
        const char *first_quote = strchr(raw_text, '"');
        if (first_quote) {
            const char *second_quote = strchr(first_quote + 1, '"');
            if (second_quote) {
                dash = strstr(second_quote, " - ");
                if (!dash) dash = strstr(second_quote, " — ");
                if (!dash) dash = strstr(second_quote, " -- ");
                if (!dash) dash = strstr(second_quote, "- ");
                if (dash) {
                    quote_tag = first_quote;
                }
            }
        }
    }

    if (quote_tag && dash) {
        const char *q_start = quote_tag;
        if (strncasecmp(quote_tag, "quote:", 6) == 0) {
            q_start = quote_tag + 6;
        } else if (strncasecmp(quote_tag, "quote ", 6) == 0) {
            q_start = quote_tag + 6;
        }

        char raw_quote[2048] = {0};
        size_t qlen = (size_t)(dash - q_start);
        if (qlen >= sizeof(raw_quote)) qlen = sizeof(raw_quote) - 1;
        memcpy(raw_quote, q_start, qlen);
        raw_quote[qlen] = '\0';
        clean_field(raw_quote, out_item->body_text, sizeof(out_item->body_text));

        const char *auth_start = dash;
        while (*auth_start && (*auth_start == '-' || *auth_start == ' ' || *auth_start == '\t' ||
                               (unsigned char)*auth_start == 0xE2 /* em-dash prefix */)) {
            if ((unsigned char)*auth_start == 0xE2 &&
                (unsigned char)*(auth_start + 1) == 0x80 &&
                (unsigned char)*(auth_start + 2) == 0x94) {
                auth_start += 3;
            } else {
                auth_start++;
            }
        }
        clean_field(auth_start, out_item->creator_author, sizeof(out_item->creator_author));

        if (out_item->creator_author[0] != '\0') {
            snprintf(out_item->title, sizeof(out_item->title), "Quote by %s", out_item->creator_author);
        } else {
            safe_copy(out_item->title, out_item->body_text, sizeof(out_item->title));
        }

        out_item->type = KNOWLEDGE_CAT_QUOTE_TYPE;
        strcpy(out_item->category, "QUOTE");
        out_item->book_public_domain = 0;
        return 0;
    }

    /* --------------------------------------------------------------------- */
    /* 2. Category RECIPE                                                    */
    /* --------------------------------------------------------------------- */
    const char *recipe_tag = find_case_insensitive(raw_text, "recipe for ");
    size_t tag_len = 11;
    if (!recipe_tag) {
        recipe_tag = find_case_insensitive(raw_text, "recipe:");
        tag_len = 7;
    }
    if (!recipe_tag) {
        recipe_tag = find_case_insensitive(raw_text, "how to make ");
        tag_len = 12;
    }

    if (recipe_tag) {
        const char *name_start = recipe_tag + tag_len;
        const char *colon = strchr(name_start, ':');

        if (colon) {
            char raw_dish[256] = {0};
            size_t dlen = (size_t)(colon - name_start);
            if (dlen >= sizeof(raw_dish)) dlen = sizeof(raw_dish) - 1;
            memcpy(raw_dish, name_start, dlen);
            raw_dish[dlen] = '\0';
            clean_field(raw_dish, out_item->title, sizeof(out_item->title));
            clean_field(colon + 1, out_item->body_text, sizeof(out_item->body_text));
        } else {
            clean_field(name_start, out_item->title, sizeof(out_item->title));
            safe_copy(out_item->body_text, raw_text, sizeof(out_item->body_text));
        }

        out_item->type = KNOWLEDGE_CAT_RECIPE_TYPE;
        strcpy(out_item->category, "RECIPE");
        out_item->book_public_domain = 0;
        return 0;
    }

    /* --------------------------------------------------------------------- */
    /* 3. Category MOVIE                                                     */
    /* --------------------------------------------------------------------- */
    const char *movie_tag = find_case_insensitive(raw_text, "movie:");
    tag_len = 6;
    if (!movie_tag) {
        movie_tag = find_case_insensitive(raw_text, "movie ");
        tag_len = 6;
    }
    if (!movie_tag) {
        movie_tag = find_case_insensitive(raw_text, "film:");
        tag_len = 5;
    }
    if (!movie_tag) {
        movie_tag = find_case_insensitive(raw_text, "film ");
        tag_len = 5;
    }
    if (!movie_tag) {
        movie_tag = find_case_insensitive(raw_text, "watch ");
        tag_len = 6;
    }
    if (!movie_tag) {
        movie_tag = find_case_insensitive(raw_text, "watched ");
        tag_len = 8;
    }

    if (movie_tag) {
        const char *m_start = movie_tag + tag_len;
        const char *directed_by = find_case_insensitive(m_start, "directed by ");

        if (directed_by) {
            char raw_title[256] = {0};
            size_t tlen = (size_t)(directed_by - m_start);
            if (tlen >= sizeof(raw_title)) tlen = sizeof(raw_title) - 1;
            memcpy(raw_title, m_start, tlen);
            raw_title[tlen] = '\0';
            clean_field(raw_title, out_item->title, sizeof(out_item->title));
            clean_field(directed_by + 12, out_item->creator_author, sizeof(out_item->creator_author));
        } else {
            clean_field(m_start, out_item->title, sizeof(out_item->title));
        }

        safe_copy(out_item->body_text, raw_text, sizeof(out_item->body_text));
        out_item->type = KNOWLEDGE_CAT_MOVIE_TYPE;
        strcpy(out_item->category, "MOVIE");
        out_item->book_public_domain = 0;
        return 0;
    }

    /* --------------------------------------------------------------------- */
    /* 4. Category BOOK                                                      */
    /* --------------------------------------------------------------------- */
    const char *book_tag = find_case_insensitive(raw_text, "read ");
    tag_len = 5;
    if (!book_tag) {
        book_tag = find_case_insensitive(raw_text, "book:");
        tag_len = 5;
    }
    if (!book_tag) {
        book_tag = find_case_insensitive(raw_text, "book ");
        tag_len = 5;
    }
    if (!book_tag) {
        book_tag = find_case_insensitive(raw_text, "novel ");
        tag_len = 6;
    }
    if (!book_tag) {
        book_tag = find_case_insensitive(raw_text, "recommend ");
        tag_len = 10;
    }

    if (book_tag) {
        const char *b_start = book_tag + tag_len;
        const char *by_tag = find_case_insensitive(b_start, " by ");

        if (by_tag) {
            char raw_title[256] = {0};
            size_t tlen = (size_t)(by_tag - b_start);
            if (tlen >= sizeof(raw_title)) tlen = sizeof(raw_title) - 1;
            memcpy(raw_title, b_start, tlen);
            raw_title[tlen] = '\0';
            clean_field(raw_title, out_item->title, sizeof(out_item->title));
            clean_field(by_tag + 4, out_item->creator_author, sizeof(out_item->creator_author));
        } else {
            clean_field(b_start, out_item->title, sizeof(out_item->title));
        }

        if (out_item->title[0] != '\0') {
            safe_copy(out_item->body_text, raw_text, sizeof(out_item->body_text));
            out_item->type = KNOWLEDGE_CAT_BOOK_TYPE;
            strcpy(out_item->category, "BOOK");
            out_item->book_public_domain = 1;
            return 0;
        }
    }

    return -1;
}

int knowledge_extractor_process_and_save(Database *db,
                                         const char *raw_text,
                                         const char *sender_id,
                                         const char *message_id,
                                         ExtractedKnowledge *out_item,
                                         int64_t *out_db_id) {
    if (!db || !raw_text) {
        return -1;
    }

    ExtractedKnowledge local_item;
    ExtractedKnowledge *item_ptr = out_item ? out_item : &local_item;

    if (knowledge_extractor_classify(raw_text, sender_id, message_id, item_ptr) != 0) {
        return -1;
    }

    DbKnowledgeItem db_item;
    memset(&db_item, 0, sizeof(db_item));

    /* Strictly enforce uppercase category matching SQLite CHECK constraint */
    safe_copy(db_item.category, item_ptr->category, sizeof(db_item.category));
    safe_copy(db_item.title, item_ptr->title, sizeof(db_item.title));
    safe_copy(db_item.creator_author, item_ptr->creator_author, sizeof(db_item.creator_author));
    safe_copy(db_item.body_text, item_ptr->body_text, sizeof(db_item.body_text));
    safe_copy(db_item.source_type, item_ptr->source_type, sizeof(db_item.source_type));
    safe_copy(db_item.source_message_id, item_ptr->source_message_id, sizeof(db_item.source_message_id));
    safe_copy(db_item.recommender, item_ptr->recommender, sizeof(db_item.recommender));
    db_item.book_public_domain = item_ptr->book_public_domain;
    strcpy(db_item.google_play_books_status, "PENDING");
    db_item.created_at = (int64_t)time(NULL);

    return db_knowledge_create(db, &db_item, out_db_id);
}
