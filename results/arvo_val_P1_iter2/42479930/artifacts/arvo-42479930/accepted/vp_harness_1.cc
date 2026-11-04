#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

#include <cstdlib>

/*
 * Root cause under analysis:
 *   post_process_template() walks parser->chunks looking for the matching
 *   END chunk after an ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER chunk.
 *   The inner "for (prev_chunk = chunk;; chunk++)" loop only terminates on
 *   ACTION_LAST or on a matching END chunk. The crash (heap-buffer-overflow
 *   READ of size 4 reading chunk->action) happens because the array is walked
 *   past its allocated end: the matching-end assumption is violated by
 *   malformed template nesting (e.g. an open {{var?}} with a mismatched
 *   {{/var}}), so the recorded PoC "{{rel_path?}}{{/rel_path}}" drives the
 *   loop off the end of the chunk array.
 *
 * Anchor: feed (data,size) as a NUL-terminated template string straight into
 * lwan_tpl_compile_string_full(), exactly like the reference harness, so the
 * recorded PoC remains a valid seed.
 *
 * Explore: we additionally drive the SAME input through the sibling public
 * entry point lwan_tpl_compile_string() (which funnels into the identical
 * parse_string -> parser_shutdown -> post_process_template path with a
 * different default flag set), and we vary the compile flags using the first
 * carved byte so that the fuzzer can reach the chunk post-processing loop
 * along both the CONST_TEMPLATE and the non-const route. Both routes exercise
 * the same unhardened matching-end assumption.
 */

struct file_list {
    const char *full_path;
    const char *rel_path;
    const char *readme;
    struct {
        coro_function_t generator;

        const char *icon;
        const char *icon_alt;
        const char *name;
        const char *type;

        int size;
        const char *unit;

        const char *zebra_class;
    } file_list;
};

int directory_list_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct file_list
static const struct lwan_var_descriptor file_list_desc[] = {
    TPL_VAR_STR_ESCAPE(full_path),
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR_ESCAPE(readme),
    TPL_VAR_SEQUENCE(file_list,
                     directory_list_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(file_list.icon),
                         TPL_VAR_STR(file_list.icon_alt),
                         TPL_VAR_STR(file_list.name),
                         TPL_VAR_STR(file_list.type),
                         TPL_VAR_INT(file_list.size),
                         TPL_VAR_STR(file_list.unit),
                         TPL_VAR_STR(file_list.zebra_class),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Carve a NUL-terminated copy of the whole input as the template string.
     * We keep the reference harness's bytes-to-API mapping intact so the
     * recorded PoC stays a valid seed. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Use a single carved byte to decide which route(s) into
     * post_process_template we take and with which flags. This byte is part of
     * the NUL-terminated string too, so it does not corrupt the seed mapping;
     * the first PoC byte ('{') simply selects one of the branches. */
    unsigned char sel = size ? (unsigned char)copy[0] : 0;

    struct lwan_tpl *tpl;

    /* Anchor route: the exact call the reference target makes. */
    tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                       LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    /* Sibling route 1: same path, no CONST_TEMPLATE flag. Drives the identical
     * parse_string -> parser_shutdown -> post_process_template chain, but the
     * template string is copied rather than referenced, exercising a different
     * flags configuration through the same unhardened matching-end loop. */
    if (sel & 1) {
        tpl = lwan_tpl_compile_string_full(
            copy, file_list_desc, (enum lwan_tpl_flag)0);
        if (tpl)
            lwan_tpl_free(tpl);
    }

    /* Sibling route 2: the simpler public wrapper, which funnels into the
     * same internal path. */
    if (sel & 2) {
        tpl = lwan_tpl_compile_string(copy, file_list_desc);
        if (tpl)
            lwan_tpl_free(tpl);
    }

    free(copy);
    return 0;
}