#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

#include <cstddef>
#include <cstdlib>

/*
 * H3 probe: post_process_template's "chunk = prev_chunk + 1" skip followed by
 * the FOREACH increment, with well-formed but empty / adjacent sections that
 * sit right at EOF.
 *
 * New route: the template text is assembled through lwan's own string buffer
 * API (lwan_strbuf_*). It is not copied into a static char array as the
 * reference harness does. The first compile uses the fuzz bytes exactly as
 * the reference harness does: the same NUL-terminated text, CONST_TEMPLATE
 * mode. So the recorded PoC remains a valid seed. A second compile then
 * splices the fuzz text in front of a fixed, well-formed but empty section
 * that ends at EOF. That puts the adjacent-section / ACTION_LAST skip on the
 * exact boundary of the chunk array, in either template mode.
 * The render stage (lwan_tpl_apply) is deliberately never driven.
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

/* Well-formed but empty / adjacent sections placed at EOF (H3 shapes). */
static const char *const eof_suffixes[] = {
    "{{rel_path?}}{{/rel_path?}}",
    "{{#file_list}}{{/file_list}}",
    "{{rel_path?}}{{#file_list}}{{/file_list}}{{/rel_path?}}",
    "{{#file_list}}{{/file_list}}{{#file_list}}{{/file_list}}",
    "{{rel_path?}}{{/rel_path?}}{{rel_path?}}{{/rel_path?}}",
    "{{^rel_path?}}{{/rel_path?}}",
};

static size_t text_len(const uint8_t *data, size_t size)
{
    /* Mirror the reference harness: the template is the C string formof the
     * fuzz bytes, truncated at the first embedded NUL. */
    const void *nul = memchr(data, '\0', size);
    if (nul)
        return (size_t)((const uint8_t *)nul - data);
    return size;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 32768)
        return 0;

    size_t tlen = text_len(data, size);

    /* --- Anchor: compile the fuzz bytes exactly as the reference harness.
     * Route the text through lwan_strbuf instead of a static buffer, so a
     * region function (lwan_strbuf_*) not touched by the accepted set runs. */
    struct lwan_strbuf buf;
    if (!lwan_strbuf_init(&buf))
        return 0;
    if (!lwan_strbuf_set(&buf, (const char *)data, tlen)) {
        lwan_strbuf_free(&buf);
        return 0;
    }

    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        lwan_strbuf_get_buffer(&buf), file_list_desc,
        LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl); /* do NOT render: stay off lwan_tpl_apply path */

    /* --- Explore: select an EOF empty/adjacent-section suffix from one carved
     * control byte, splice the fuzz text in front of it, and compile through
     * the public, non-full entry point lwan_tpl_compile_string (default flags,
     * i.e. NOT CONST_TEMPLATE). That exercises a different template mode and a
     * public API that no accepted harness calls, driving the carved text
     * through it before reaching the anchored compile region. */
    size_t sel = (size_t)data[0] %
                 (sizeof(eof_suffixes) / sizeof(eof_suffixes[0]));
    const char *suffix = eof_suffixes[sel];

    /* fuzz text (minus the control byte) as a prefix, then the empty section */
    lwan_strbuf_reset(&buf);
    if (tlen > 1)
        lwan_strbuf_set(&buf, (const char *)data + 1, tlen - 1);
    lwan_strbuf_append_str(&buf, suffix, strlen(suffix));

    struct lwan_tpl *tpl2 =
        lwan_tpl_compile_string(lwan_strbuf_get_buffer(&buf), file_list_desc);
    if (tpl2)
        lwan_tpl_free(tpl2); /* again: never render */

    lwan_strbuf_free(&buf);

    return 0;
}