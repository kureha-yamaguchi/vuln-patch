#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/*
 * Route: drive the raw markdown bytes straight into md_parse() with our own
 * MD_PARSER callbacks (instead of only through the HTML renderer).
 *
 * Pass 1 uses the input's own flags. Pass 2 forces tables, wiki-links and
 * permissive autolinks on, so the same bytes reach md_analyze_inlines through
 * md_process_table_row/md_process_table_cell and the autolink/rollback code
 * the fix touched. Pass 3 renders through md_html like the reference harness.
 *
 * Oracle: on a successful parse, every enter_block/enter_span must be closed
 * by a leave of the same type, in LIFO order. That holds for any correct
 * implementation. A fix that only suppresses an assert (e.g. "break" instead
 * of MD_ASSERT on title_mark) can leave spans unbalanced, and this catches it.
 */

#define STACK_MAX 8192

typedef struct {
    int blk_stack[STACK_MAX];
    int blk_depth;
    int span_stack[STACK_MAX];
    int span_depth;
    int violated;
    const char* why;
} CHECK_STATE;

static int
cb_enter_block(MD_BLOCKTYPE type, void* detail, void* userdata)
{
    CHECK_STATE* st = (CHECK_STATE*) userdata;
    (void) detail;
    if(st->blk_depth < STACK_MAX)
        st->blk_stack[st->blk_depth] = (int) type;
    st->blk_depth++;
    return 0;
}

static int
cb_leave_block(MD_BLOCKTYPE type, void* detail, void* userdata)
{
    CHECK_STATE* st = (CHECK_STATE*) userdata;
    (void) detail;
    if(st->blk_depth <= 0) {
        if(!st->violated) { st->violated = 1; st->why = "leave_block without enter"; }
        return 0;
    }
    st->blk_depth--;
    if(st->blk_depth < STACK_MAX && st->blk_stack[st->blk_depth] != (int) type) {
        if(!st->violated) { st->violated = 1; st->why = "leave_block type mismatch"; }
    }
    return 0;
}

static int
cb_enter_span(MD_SPANTYPE type, void* detail, void* userdata)
{
    CHECK_STATE* st = (CHECK_STATE*) userdata;
    (void) detail;
    if(st->span_depth < STACK_MAX)
        st->span_stack[st->span_depth] = (int) type;
    st->span_depth++;
    return 0;
}

static int
cb_leave_span(MD_SPANTYPE type, void* detail, void* userdata)
{
    CHECK_STATE* st = (CHECK_STATE*) userdata;
    (void) detail;
    if(st->span_depth <= 0) {
        if(!st->violated) { st->violated = 1; st->why = "leave_span without enter"; }
        return 0;
    }
    st->span_depth--;
    if(st->span_depth < STACK_MAX && st->span_stack[st->span_depth] != (int) type) {
        if(!st->violated) { st->violated = 1; st->why = "leave_span type mismatch"; }
    }
    return 0;
}

static int
cb_text(MD_TEXTTYPE type, const MD_CHAR* text, MD_SIZsize, void* userdata)
{
    (void) type; (void) text; (void) size; (void) userdata;
    return 0;
}

static void
process_output(const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    (void) text; (void) size; (void) userdata;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < 8)
        return 0;

    unsigned int parser_flags = *(const unsigned int*) data;
    data += 4; size -= 4;
    unsigned int renderer_flags = *(const unsigned int*) data;
    data += 4; size -= 4;

    /* ---- Route 1: direct md_parse with balance-checking callbacks ---- */
    {
        CHECK_STATE st;
        memset(&st, 0, sizeof(st));

        MD_PARSER parser;
        memset(&parser, 0, sizeof(parser));
        parser.abi_version   = 0;
        parser.flags         = parser_flags;
        parser.enter_block   = cb_enter_block;
        parser.leave_block   = cb_leave_block;
        parser.enter_span    = cb_enter_span;
        parser.leave_span    = cb_leave_span;
        parser.text          = cb_text;
        parser.debug_log     = NULL;
        parser.syntax        = NULL;

        int ret = md_parse((const MD_CHAR*) data, (MD_SIZE) size, &parser, &st);

        /* Only assert the balance relation on a clean parse: a rejected or
         * aborted parse may legitimately leave things open. */
        if(ret == 0 && !st.violated) {
            if(st.blk_depth != 0) {
                fprintf(stderr, "[oracle:block-balance] unbalanced block nesting depth=%d\n", st.blk_depth);
                abort();
            }
            if(st.span_depth != 0) {
                fprintf(stderr, "[oracle:span-balance] unbalanced span nesting depth=%d\n", st.span_depth);
                abort();
            }
        }
        if(st.violated) {
            fprintf(stderr, "[oracle:nesting] %s\n", st.why ? st.why : "nesting invariant broken");
            abort();
        }
    }

    /* ---- Route 2: same bytes, forced table/wiki/autolink flags ---- */
    {
        CHECK_STATE st;
        memset(&st, 0, sizeof(st));

        unsigned int forced = parser_flags
            | MD_FLAG_TABLES
            | MD_FLAG_WIKILINKS
            | MD_FLAG_PERMISSIVEAUTOLINKS
            | MD_FLAG_STRIKETHROUGH
            | MD_FLAG_LATEXMATHSPANS;

        MD_PARSER parser;
        memset(&parser, 0, sizeof(parser));
        parser.abi_version   = 0;
        parser.flags         = forced;
        parser.enter_block   = cb_enter_block;
        parser.leave_block   = cb_leave_block;
        parser.enter_span    = cb_enter_span;
        parser.leave_span    = cb_leave_span;
        parser.text          = cb_text;
        parser.debug_log     = NULL;
        parser.syntax        = NULL;

        int ret = md_parse((const MD_CHAR*) data, (MD_SIZE) size, &parser, &st);

        if(ret == 0 && !st.violated) {
            if(st.blk_depth != 0) {
                fprintf(stderr, "[oracle:block-balance2] unbalanced block depth=%d\n", st.blk_depth);
                abort();
            }
            if(st.span_depth != 0) {
                fprintf(stderr, "[oracle:span-balance2] unbalanced span depth=%d\n", st.span_depth);
                abort();
            }
        }
        if(st.violated) {
            fprintf(stderr, "[oracle:nesting2] %s\n", st.why ? st.why : "nesting invariant broken");
            abort();
        }
    }

    /* ---- Route 3: anchor — same bytes through the HTML renderer ---- */
    {
        char* out = malloc(size * 3 + 1);
        if(out != NULL) {
            md_html((const MD_CHAR*) data, (MD_SIZE) size,
                    process_output, out, parser_flags, renderer_flags);
            free(out);
        }
    }

    return 0;
}