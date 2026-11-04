#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"
/* md4c-html.h transitively includes md4c.h, which declares the public
 * md_parse() entry point and the MD_PARSER struct / flag macros. */

/* --- Minimal span/block callbacks that do real work (counting) so the
 *     parse is actually driven, but never touch the input buffer unsafely. */

static int
cb_enter_block(MD_BLOCKTYPE type, void* detail, void* userdata)
{
    unsigned* counters = (unsigned*) userdata;
    counters[0]++;
    (void) type; (void) detail;
    return 0;
}

static int
cb_leave_block(MD_BLOCKTYPE type, void* detail, void* userdata)
{
    unsigned* counters = (unsigned*) userdata;
    counters[1]++;
    (void) type; (void) detail;
    return 0;
}

static int
cb_enter_span(MD_SPANTYPE type, void* detail, void* userdata)
{
    unsigned* counters = (unsigned*) userdata;
    counters[2]++;
    (void) type; (void) detail;
    return 0;
}

static int
cb_leave_span(MD_SPANTYPE type, void* detail, void* userdata)
{
    unsigned* counters = (unsigned*) userdata;
    counters[3]++;
    (void) type; (void) detail;
    return 0;
}

static int
cb_text(MD_TEXTTYPE type, const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    unsigned* counters = (unsigned*) userdata;
    counters[4] += (unsigned) size;
    (void) type; (void) text;
    return 0;
}

static void
cb_debug_log(const char* msg, void* userdata)
{
    (void) msg; (void) userdata;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: first 4 bytes are
     * parser flags, next 4 bytes are renderer flags, remainder is the markdown
     * payload passed verbatim (no re-encoding, no length prefix). */
    unsigned int parser_flags = *(const unsigned int*) data;
    data += 4; size -= 4;
    unsigned int renderer_flags = *(const unsigned int*) data;
    data += 4; size -= 4;

    /* Fold renderer_flags into the parser-flag space so the fuzzer's mutation
     * of those bytes still exercises distinct parser behaviour. This lets the
     * PoC seed vary into table / wiki-link routes that reach md_analyze_inlines
     * via md_process_table_row -> md_process_table_cell (the uncovered
     * route-in frames) as well as the normal-block route. */
    parser_flags ^= (renderer_flags << 1);

    /* NEW ROUTE: call the public md_parse() entry point DIRECTLY with our own
     * MD_PARSER and our own callbacks, rather than going through md_html().
     * This drives the same input bytes through md_process_doc ->
     * md_process_all_blocks -> md_process_leaf_block ->
     * md_process_normal_block_contents / md_process_table_* ->
     * md_analyze_inlines -> md_resolve_links -> md_is_inline_link_spec
     * along a call path (md_parse invoked by the harness, not by md_html)
     * that no accepted harness walks. */

    unsigned counters[5] = { 0, 0, 0, 0, 0 };

    MD_PARSER parser;
    parser.abi_version = 0;
    parser.flags       = parser_flags;
    parser.enter_block = cb_enter_block;
    parser.leave_block = cb_leave_block;
    parser.enter_span  = cb_enter_span;
    parser.leave_span  = cb_leave_span;
    parser.text        = cb_text;
    parser.debug_log   = cb_debug_log;
    parser.syntax      = NULL;

    /* Drive the input through the direct md_parse() route. On the vulnerable
     * build this reaches md_is_inline_link_spec; on a fixed build the whole
     * parse completes and the fuzzer explores this new route further. */
    int ret = md_parse((const MD_CHAR*) data, (MD_SIZE) size,
                       &parser, (void*) counters);

    /* Metamorphic oracle: re-parse the SAME bytes with the SAME parser a
     * second time. A correct, stateless md_parse() must be deterministic:
     * identical input and identical parser must yield identical callback
     * counts and identical return value. A disagreement means parser state
     * leaked between invocations (a sibling bug class around the mark-chain /
     * link-resolution state that md_resolve_links and md_is_inline_link_spec
     * live in). */
    unsigned counters2[5] = { 0, 0, 0, 0, 0 };
    int ret2 = md_parse((const MD_CHAR*) data, (MD_SIZE) size,
                        &parser, (void*) counters2);

    if (ret == ret2) {
        for (int i = 0; i < 5; i++) {
            if (counters[i] != counters2[i]) {
                fprintf(stderr,
                    "[oracle:md_parse_nondeterministic] "
                    "counter[%d] first=%u second=%u (ret=%d)\n",
                    i, counters[i], counters2[i], ret);
                abort();
            }
        }
    }

    return 0;
}