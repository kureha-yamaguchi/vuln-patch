#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/*
 * H5 route: parser_shutdown / post_process_template reached through the
 * lwan_tpl_compile_string PUBLIC entry point (not lwan_tpl_compile_string_full,
 * which the accepted harnesses already drive).  lwan_tpl_compile_string calls
 * lwan_tpl_compile_string_full internally with flags 0, so this exercises the
 * SAME missing-sentinel region along a public entry point that no accepted
 * harness calls, and with a different flags value (0 vs LWAN_TPL_FLAG_CONST_TEMPLATE).
 *
 * We carve the controlling fields the root-cause statement names:
 *   - block-kind byte: which opener dialect to prepend (?, #, ^, {{{)
 *   - a trailing-text selector byte: whether the template ends exactly at a
 *     closing "}}" (no ACTION_LAST emitted) or has trailing text.
 * The remaining bytes are the raw template payload, kept as-is so the recorded
 * PoC survives as a valid seed (the PoC has no prefix/suffix of its own; when
 * the selector bytes decode to "no synthetic wrapper" we pass payload verbatim).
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
    if (size < 2)
        return 0;

    /* Carve the two controlling selector bytes; give libFuzzer the full range. */
    uint8_t kind = data[0];
    uint8_t wrap = data[1];
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    /* Build the template text into a heap buffer, NUL-terminated. */
    /* Max synthetic prefix+suffix is small and bounded. */
    static const char *openers[4] = {"{{rel_path?}}",
                                     "{{#file_list}}",
                                     "{{^rel_path?}}",
                                     "{{{rel_path}}}"};
    const char *prefix = "";
    const char *suffix = "";

    /*
     * wrap selects whether we splice the fuzz payload into a synthetic
     * missing-sentinel container (template ends exactly at a closing "}}").
     * wrap == 0  -> pass payload verbatim (preserves the recorded PoC exactly).
     * wrap & 1   -> prepend opener[kind%4]; leave payload to supply the closer.
     * wrap & 2   -> append a bare closing tag so the template ends at "}}".
     */
    if (wrap & 1)
        prefix = openers[kind & 3];
    if (wrap & 2) {
        /* Append a closing tag whose kind matches the opener where relevant. */
        switch (kind & 3) {
        case 1: suffix = "{{/file_list}}"; break;
        default: suffix = "{{/rel_path}}"; break;
        }
    }

    size_t plen = strlen(prefix);
    size_t slen = strlen(suffix);
    size_t total = plen + payload_len + slen;

    char *buf = (char *)malloc(total + 1);
    if (!buf)
        return 0;

    memcpy(buf, prefix, plen);
    memcpy(buf + plen, payload, payload_len);
    memcpy(buf + plen + slen /* placeholder, corrected below */, "", 0);
    memcpy(buf + plen + payload_len, suffix, slen);
    buf[total] = '\0';

    /*
     * Primary new route: lwan_tpl_compile_string (public entry point NOT driven
     * by the anchored harness; internally flags == 0 path into parse_string ->
     * parser_shutdown -> post_process_template).
     */
    struct lwan_tpl *tpl = lwan_tpl_compile_string(buf, file_list_desc);
    if (tpl)
        lwan_tpl_free(tpl);

    free(buf);
    return 0;
}