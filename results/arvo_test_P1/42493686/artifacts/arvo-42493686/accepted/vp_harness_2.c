#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define MAX_DEPTH 4096

typedef struct {
    int block_stack[MAX_DEPTH];
    int n_blocks;
    int span_stack[MAX_DEPTH];
    int n_spans;
    int overflow;
    unsigned long sink;
} CHECK_STATE;

static void
process_output(const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    (void) text; (void) size; (void) userdata;
}

static int
cb_enter_block(MD_BLOCKTYPE type, void* detail, void* userdata)
{
    CHECK_STATE* st = (CHECK_STATE*) userdata;
    (void) detail;
    if(st->n_blocks < MAX_DEPTH)
        st->block_stack[st->n_blocks] = (int) type;
    else
        st->overflow = 1;
    st->n_blocks++;
    return 0;
}

static int
cb_leave_block(MD_BLOCKTYPE type, void* detail, void* userdata)
{
    CHECK_STATE* st = (CHECK_STATE*) userdata;
    (void) detail;
    if(st->n_blocks <= 0) {
        fprintf(stderr, "[oracle:block-underflow] leave_block %d with empty stack\n", (int) type);
        abort();
    }
    st->n_blocks--;
    if(!st->overflow && st->n_blocks < MAX_DEPTH &&
       st->block_stack[st->n_blocks] != (int) type) {
        fprintf(stderr, "[oracle:block-mismatch] leave %d but top is %d\n",
                (int) type, st->block_stack[st->n_blocks]);
        abort();
    }
    return 0;
}

static int
cb_enter_span(MD_SPANTYPE type, void* detail, void* userdata)
{
    CHECK_STATE* st = (CHECK_STATE*) userdata;
    (void) detail;
    if(st->n_spans < MAX_DEPTH)
        st->span_stack[st->n_spans] = (int) type;
    else
        st->overflow = 1;
    st->n_spans++;
    return 0;
}

static int
cb_leave_span(MD_SPANTYPE type, void* detail, void* userdata)
{
    CHECK_STATE* st = (CHECK_STATE*) userdata;
    (void) detail;
    if(st->n_spans <= 0) {
        fprintf(stderr, "[oracle:span-underflow] leave_span %d with empty stack\n", (int) type);
        abort();
    }
    st->n_spans--;
    if(!st->overflow && st->n_spans < MAX_DEPTH &&
       st->span_stack[st->n_spans] != (int) type) {
        fprintf(stderr, "[oracle:span-mismatch] leave %d but top is %d\n",
                (int) type, st->span_stack[st->n_spans]);
        abort();
    }
    return 0;
}

static int
cb_text(MD_TEXTTYPE type, const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    CHECK_STATE* st = (CHECK_STATE*) userdata;
    (void) type;
    if(size > 0) {
        if(text == NULL) {
            fprintf(stderr, "[oracle:text-null] NULL text with size %u\n", (unsigned) size);
            abort();
        }
        /* Touch both ends so ASan sees any out-of-bounds text range. */
        st->sink += (unsigned char) text[0];
        st->sink += (unsigned char) text[size - 1];
    }
    return 0;
}

static void
cb_debug_log(const char* msg, void* userdata)
{
    (void) msg; (void) userdata;
}

static void
run_parse(const MD_CHAR* text, MD_SIZE size, unsigned flags)
{
    CHECK_STATE* st = (CHECK_STATE*) calloc(1, sizeof(CHECK_STATE));
    if(st == NULL)
        return;

    MD_PARSER parser = {
        0,
        flags,
        cb_enter_block,
        cb_leave_block,
        cb_enter_span,
        cb_leave_span,
        cb_text,
        cb_debug_log,
        NULL
    };

    int ret = md_parse(text, size, &parser, (void*) st);
    if(ret == 0 && !st->overflow) {
        if(st->n_blocks != 0) {
            fprintf(stderr, "[oracle:block-unbalanced] %d blocks left open\n", st->n_blocks);
            abort();
        }
        if(st->n_spans != 0) {
            fprintf(stderr, "[oracle:span-unbalanced] %d spans left open\n", st->n_spans);
            abort();
        }
    }
    free(st);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < 8)
        return 0;

    unsigned int parser_flags;
    unsigned int renderer_flags;
    memcpy(&parser_flags, data, 4);
    data += 4; size -= 4;
    memcpy(&renderer_flags, data, 4);
    data += 4; size -= 4;

    const MD_CHAR* text = (const MD_CHAR*) data;
    MD_SIZE text_size = (MD_SIZE) size;

    /* Route 1: drive the raw parser directly with the same flags and bytes. */
    run_parse(text, text_size, parser_flags);

    /* Route 2: flip table / wikilink modes to reach md_process_table_row ->
     * md_analyze_inlines -> md_resolve_links with table_mode, and the
     * wiki-link resolution branch of md_resolve_links. */
    run_parse(text, text_size, parser_flags ^ (MD_FLAG_TABLES | MD_FLAG_WIKILINKS));

    /* Route 3: original HTML renderer path. */
    char *out = malloc(size * 3 + 1);
    md_html(text, text_size, process_output, out, parser_flags, renderer_flags);
    free(out);

    return 0;
}