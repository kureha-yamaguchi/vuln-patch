#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "md4c-html.h"

/*
 * Harness goal: drive the fuzzed input deep into md_is_inline_link_spec()
 * via the public md_html() entry point, along the link-resolution path.
 *
 * Root cause (from the crash report): md_is_inline_link_spec() reads a
 * character at an offset (CH(off)) under the assumption that `off` still
 * lies within the buffer / the current line's bounds after it has walked
 * across optional whitespace, newlines and (possibly multiline) link
 * destinations/titles. When the computed line_index / off combination runs
 * past the backing text buffer, the CH(off) dereference performs a
 * heap-buffer-overflow READ of size 1.
 *
 * A sibling bug is any other way to make md_resolve_links() feed
 * md_is_inline_link_spec() an `off` that advances past the allocated text
 * while scanning the inline link spec "( ... )". To maximise the diversity
 * of parse states reaching that frame we keep the reference harness's exact
 * byte-to-API mapping (parser_flags / renderer_flags prefix, then raw
 * payload fed directly to md_html with no re-encoding), which lets the
 * seeded PoC replay verbatim, while the fuzzer mutates both the flag words
 * and the markdown body to explore alternate link-scanning routes:
 *   - different MD_FLAG_* combinations (wikilinks, permissive autolinks,
 *     tables) change how marks are collected and resolved;
 *   - mutated bracket / paren / title structures change how far
 *     md_is_inline_link_spec walks before dereferencing.
 *
 * This is the most direct route from the fuzz entrypoint through the
 * patched region; later harnesses can take table-mode / reference-link
 * sibling paths.
 */

static void
process_output(const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    /* Dummy sink: force the renderer to actually traverse the output so the
     * whole parse->render path (including inline link resolution) executes.
     * Touch the bytes to avoid the compiler optimising the callback away. */
    volatile MD_CHAR sink = 0;
    MD_SIZE i;
    (void) userdata;
    for(i = 0; i < size; i++)
        sink ^= text[i];
    (void) sink;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Mirror the reference harness's carving exactly so the recorded PoC
     * remains a valid seed: 4 bytes parser_flags, 4 bytes renderer_flags,
     * remainder is the markdown payload passed straight to md_html. */
    if(size < 8)
        return 0;

    unsigned int parser_flags;
    unsigned int renderer_flags;
    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);
    data += 8;
    size -= 8;

    /* Copy the payload into its own exactly-sized buffer. This is important
     * for the root cause under test: md4c reads the text through offset
     * arithmetic (CH(off)) and an over-read past `size` will land outside
     * this allocation, so a tightly-sized buffer under ASan makes the
     * sibling over-read observable rather than silently reading into the
     * libFuzzer data region. We do NOT NUL-terminate and we pass the exact
     * length, matching how md_html consumes (input, input_size). */
    MD_SIZE payload_size = (MD_SIZE) size;
    char *input = (char*) malloc(payload_size ? payload_size : 1);
    if(input == NULL)
        return 0;
    if(payload_size > 0)
        memcpy(input, data, payload_size);

    /* Output buffer passed as userdata, as in the reference harness. */
    char *out = (char*) malloc((payload_size ? payload_size : 1) * 3);

    md_html(input, payload_size, process_output, out, parser_flags, renderer_flags);

    free(out);
    free(input);
    return 0;
}