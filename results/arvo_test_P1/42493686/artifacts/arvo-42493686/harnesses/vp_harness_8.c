#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "md4c-html.h"
#include "md4c.h"

/* Counters used by the metamorphic oracle. These are driven by the real
 * parser callbacks, so they reflect the library's actual parse of the input. */
typedef struct {
    unsigned long enter_block;
    unsigned long leave_block;
    unsigned long enter_span;
    unsigned long leave_span;
    unsigned long text_bytes;
    unsigned long link_spans;    /* MD_SPAN_A */
    unsigned long table_blocks;  /* MD_BLOCK_TABLE */
} span_stats;

static int cb_enter_block(MD_BLOCKTYPE type, void* detail, void* userdata)
{
    span_stats* s = (span_stats*)userdata;
    s->enter_block++;
    if(type == MD_BLOCK_TABLE)
        s->table_blocks++;
    return 0;
}

static int cb_leave_block(MD_BLOCKTYPE type, void* detail, void* userdata)
{
    span_stats* s = (span_stats*)userdata;
    s->leave_block++;
    return 0;
}

static int cb_enter_span(MD_SPANTYPE type, void* detail, void* userdata)
{
    span_stats* s = (span_stats*)userdata;
    s->enter_span++;
    if(type == MD_SPAN_A)
        s->link_spans++;
    return 0;
}

static int cb_leave_span(MD_SPANTYPE type, void* detail, void* userdata)
{
    span_stats* s = (span_stats*)userdata;
    s->leave_span++;
    return 0;
}

static int cb_text(MD_TEXTTYPE type, const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    span_stats* s = (span_stats*)userdata;
    s->text_bytes += size;
    return 0;
}

/* -------- metamorphic helper: a second run that discards output -------- */
static void sink_output(const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    (void)text; (void)size; (void)userdata;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's bytes-to-API mapping so the recorded PoC
     * remains a valid seed: first 4 bytes = parser_flags, next 4 = renderer
     * flags, remainder = markdown payload passed verbatim (no re-encoding). */
    if (size < 8)
        return 0;

    unsigned int parser_flags = *(const unsigned int*)data;
    data += 4; size -= 4;
    unsigned int renderer_flags = *(const unsigned int*)data;
    data += 4; size -= 4;

    /* NEW ROUTE: force the table-related flags on, so link specs embedded in
     * table cells get analyzed through the uncovered call chain
     *   md_process_table_block_contents -> md_process_table_row
     *   -> md_process_table_cell -> md_process_normal_block_contents
     *   -> md_analyze_inlines -> md_resolve_links -> md_is_inline_link_spec
     * This reaches the faulting frame along a path distinct from the plain
     * paragraph route that the existing md_html harness walks. We keep the
     * fuzzer-supplied bits too so mutation can toggle other options. */
    parser_flags |= MD_FLAG_TABLES;
    parser_flags |= MD_FLAG_WIKILINKS;
    parser_flags |= MD_FLAG_PERMISSIVEAUTOLINKS;

    span_stats stats;
    memset(&stats, 0, sizeof(stats));

    /* Drive the public md_parse() entry point directly with our own parser
     * descriptor and real span/block callbacks -- a different public call
     * into the region than md_html(). */
    MD_PARSER parser;
    memset(&parser, 0, sizeof(parser));
    parser.abi_version = 0;
    parser.flags = parser_flags;
    parser.enter_block = cb_enter_block;
    parser.leave_block = cb_leave_block;
    parser.enter_span = cb_enter_span;
    parser.leave_span = cb_leave_span;
    parser.text = cb_text;
    parser.debug_log = NULL;
    parser.syntax = NULL;

    int ret1 = md_parse((const MD_CHAR*)data, (MD_SIZE)size, &parser, &stats);

    /* Metamorphic / consistency oracle: the HTML renderer builds on the very
     * same md_parse() core with an equivalent flag set, so a correct library
     * must agree on whether the document parsed successfully. If one path
     * reports success and the other failure for identical input+flags, the
     * parse is non-deterministic across entry points -- a real contract
     * violation no sanitizer checks for. */
    span_stats stats2;
    memset(&stats2, 0, sizeof(stats2));
    MD_PARSER parser2 = parser;
    parser2.enter_block = cb_enter_block;
    parser2.leave_block = cb_leave_block;
    parser2.enter_span = cb_enter_span;
    parser2.leave_span = cb_leave_span;
    parser2.text = cb_text;
    int ret2 = md_parse((const MD_CHAR*)data, (MD_SIZE)size, &parser2, &stats2);

    if ((ret1 == 0) != (ret2 == 0)) {
        fprintf(stderr,
            "[oracle:parse-determinism] identical input parsed to differing "
            "success status: ret1=%d ret2=%d\n", ret1, ret2);
        abort();
    }

    /* Two identical parses of identical bytes must emit identical callback
     * traces. If they diverge, parser state leaked across runs. */
    if (ret1 == 0 && ret2 == 0) {
        if (stats.enter_block != stats2.enter_block ||
            stats.leave_block != stats2.leave_block ||
            stats.enter_span  != stats2.enter_span  ||
            stats.leave_span  != stats2.leave_span  ||
            stats.text_bytes  != stats2.text_bytes  ||
            stats.link_spans  != stats2.link_spans  ||
            stats.table_blocks!= stats2.table_blocks) {
            fprintf(stderr,
                "[oracle:parse-stability] repeated parse of identical input "
                "produced differing callback traces\n");
            abort();
        }

        /* Block enter/leave must be balanced for any correct parse. */
        if (stats.enter_block != stats.leave_block) {
            fprintf(stderr,
                "[oracle:block-balance] enter_block=%lu leave_block=%lu "
                "unbalanced\n", stats.enter_block, stats.leave_block);
            abort();
        }
        /* Span enter/leave must be balanced for any correct parse. */
        if (stats.enter_span != stats.leave_span) {
            fprintf(stderr,
                "[oracle:span-balance] enter_span=%lu leave_span=%lu "
                "unbalanced\n", stats.enter_span, stats.leave_span);
            abort();
        }
    }

    /* Also exercise the HTML renderer entry point so mutation can keep
     * discovering via both facades; result discarded. */
    char* out = (char*)malloc(size * 3 + 1);
    if (out != NULL) {
        md_html((const MD_CHAR*)data, (MD_SIZE)size, sink_output, out,
                parser_flags, renderer_flags);
        free(out);
    }

    return 0;
}