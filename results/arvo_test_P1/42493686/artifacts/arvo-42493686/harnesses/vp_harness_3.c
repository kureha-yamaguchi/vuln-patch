#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stdio.h>
#include <string.h>

/*
 * Root-cause probe for md_is_inline_link_spec heap over-read.
 *
 * New route: drive the very same payload through md_parse() directly with a
 * custom MD_PARSER (no HTML renderer in between), with checking callbacks that
 * act as oracles:
 *   - enter/leave block and span calls must be balanced,
 *   - any text / link href / link title pointer that points into the input
 *     buffer must not extend past its end (catches silent over-reads where
 *     the link-spec parser walks off the end of the document).
 * Then the anchored md_html() call, mapped exactly like the reference harness.
 */

typedef struct {
    const MD_CHAR* beg;
    const MD_CHAR* end;
    long block_depth;
    long span_depth;
} probe_state;

static void
check_range(probe_state* st, const MD_CHAR* p, MD_SIZE n, const char* what)
{
    if(p == NULL || n == 0)
        return;
    if(p >= st->beg && p < st->end) {
        if((size_t)(st->end - p) < (size_t) n) {
            fprintf(stderr, "[oracle:range-%s] pointer into input extends %lu bytes past end\n",
                    what, (unsigned long)((size_t) n - (size_t)(st->end - p)));
            abort();
        }
    }
}

static int
probe_enter_block(MD_BLOCKTYPE type, void* detail, void* userdata)
{
    probe_state* st = (probe_state*) userdata;
    (void) type; (void) detail;
    st->block_depth++;
    return 0;
}

static int
probe_leave_block(MD_BLOCKTYPE type, void* detail, void* userdata)
{
    probe_state* st = (probe_state*) userdata;
    (void) type; (void) detail;
    st->block_depth--;
    if(st->block_depth < 0) {
        fprintf(stderr, "[oracle:block-balance] leave_block without matching enter\n");
        abort();
    }
    return 0;
}

static int
probe_enter_span(MD_SPANTYPE type, void* detail, void* userdata)
{
    probe_state* st = (probe_state*) userdata;
    st->span_depth++;
    if(type == MD_SPAN_A && detail != NULL) {
        MD_SPAN_A_DETAIL* a = (MD_SPAN_A_DETAIL*) detail;
        check_range(st, a->href.text, a->href.size, "href");
        check_range(st, a->title.text, a->title.size, "title");
    } else if(type == MD_SPAN_IMG && detail != NULL) {
        MD_SPAN_IMG_DETAIL* im = (MD_SPAN_IMG_DETAIL*) detail;
        check_range(st, im->src.text, im->src.size, "src");
        check_range(st, im->title.text, im->title.size, "imgtitle");
    }
    return 0;
}

static int
probe_leave_span(MD_SPANTYPE type, void* detail, void* userdata)
{
    probe_state* st = (probe_state*) userdata;
    (void) type; (void) detail;
    st->span_depth--;
    if(st->span_depth < 0) {
        fprintf(stderr, "[oracle:span-balance] leave_span without matching enter\n");
        abort();
    }
    return 0;
}

static int
probe_text(MD_TEXTTYPE type, const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    probe_state* st = (probe_state*) userdata;
    (void) type;
    check_range(st, text, size, "text");
    return 0;
}

static void
probe_debug_log(const char* msg, void* userdata)
{
    (void) msg; (void) userdata;
}

static void
html_sink(const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    (void) text; (void) size; (void) userdata;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < 8)
        return 0;

    unsigned int parser_flags;
    unsigned int renderer_flags;
    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);
    data += 8;
    size -= 8;

    /* Exact-size heap copy so any over-read of the document is caught. */
    MD_CHAR* doc = (MD_CHAR*) malloc(size ? size : 1);
    if(doc == NULL)
        return 0;
    if(size)
        memcpy(doc, data, size);

    /* (1) New route: raw md_parse with checking callbacks. */
    {
        probe_state st;
        st.beg = doc;
        st.end = doc + size;
        st.block_depth = 0;
        st.span_depth = 0;

        MD_PARSER parser = {
            0,
            parser_flags,
            probe_enter_block,
            probe_leave_block,
            probe_enter_span,
            probe_leave_span,
            probe_text,
            probe_debug_log,
            NULL
        };

        int ret = md_parse(doc, (MD_SIZE) size, &parser, &st);
        if(ret == 0) {
            if(st.block_depth != 0) {
                fprintf(stderr, "[oracle:block-balance] depth %ld at end of successful parse\n",
                        st.block_depth);
                abort();
            }
            if(st.span_depth != 0) {
                fprintf(stderr, "[oracle:span-balance] depth %ld at end of successful parse\n",
                        st.span_depth);
                abort();
            }
        }
    }

    /* (2) Anchor: same mapping as the reference harness. */
    char* out = (char*) malloc(size * 3 + 1);
    md_html(doc, (MD_SIZE) size, html_sink, out, parser_flags, renderer_flags);
    free(out);

    free(doc);
    return 0;
}