#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* Count total bytes the renderer emits, so we can run a metamorphic
 * idempotence-style check across two passes with identical settings. */
typedef struct {
    size_t total;
} out_accum;

static void
process_output(const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    out_accum* a = (out_accum*) userdata;
    if(a != NULL)
        a->total += (size_t) size;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8) {
        return 0;
    }

    /* Keep the reference harness's bytes-to-API mapping: the first 4 bytes
     * are parser flags, the next 4 are renderer flags, the remainder is the
     * markdown payload passed verbatim to md_html (same as the PoC seed). */
    unsigned int parser_flags = *(const unsigned int*)data;
    data += 4; size -= 4;
    unsigned int renderer_flags = *(const unsigned int*)data;
    data += 4; size -= 4;

    /* NEW ROUTE:
     * Force the table + wikilink + reference-style link machinery ON, so the
     * recorded PoC (and its mutations) is driven into the link-resolution
     * region through md_process_table_row -> md_process_table_cell ->
     * md_process_normal_block_contents -> md_analyze_inlines ->
     * md_resolve_links -> md_is_inline_link_spec, i.e. links resolved inside
     * table cells and inside '[[...]]' wiki-links. These paths exercise the
     * SAME root-cause assumption (offsets from multi-line link constructs
     * staying within ctx->size) along a call chain the accepted harnesses
     * never selected, because they let the fuzzed bytes choose the flags.
     *
     * MD_FLAG_TABLES=0x0100, MD_FLAG_WIKILINKS=0x0800 in md4c public header.
     * We OR them with the fuzzed parser flags so the fuzzer can still vary
     * everything else, but the table/wiki routes are always reachable. */
    unsigned int forced_parser_flags = parser_flags | 0x0100u | 0x0800u
                                     | 0x0002u  /* MD_FLAG_COLLAPSEWHITESPACE */
                                     | 0x4000u; /* MD_FLAG_PERMISSIVEAUTOLINKS group bits */

    /* First render: table/wiki route forced on. */
    out_accum acc1;
    acc1.total = 0;
    int rc1 = md_html((const MD_CHAR*) data, (MD_SIZE) size,
                      process_output, &acc1,
                      forced_parser_flags, renderer_flags);

    /* Second render: identical settings. A correct, deterministic parser must
     * produce byte-identical output for identical input and settings. This is
     * a relation true of ANY correct implementation; a mismatch (that is not
     * an outright parse failure) signals state that leaked between the two
     * runs through the link-resolution region. */
    out_accum acc2;
    acc2.total = 0;
    int rc2 = md_html((const MD_CHAR*) data, (MD_SIZE) size,
                      process_output, &acc2,
                      forced_parser_flags, renderer_flags);

    if(rc1 == 0 && rc2 == 0 && acc1.total != acc2.total) {
        fprintf(stderr,
                "[oracle:md_html-determinism] identical input/settings produced "
                "differing output sizes: %zu vs %zu\n",
                acc1.total, acc2.total);
        abort();
    }

    /* Also drive the bytes through the plain (fuzzed-flags) route afterwards,
     * so on a fixed build the fuzzer still explores the generic path from the
     * new state it discovered via the table/wiki route. */
    out_accum acc3;
    acc3.total = 0;
    md_html((const MD_CHAR*) data, (MD_SIZE) size,
            process_output, &acc3,
            parser_flags, renderer_flags);

    return 0;
}