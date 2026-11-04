#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
#include "lwan-config.h"
}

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
    /*
     * NEW ROUTE (H8): drive the SAME fuzz bytes through the config-file
     * parser state machine (parse_config / parse_section / parse_key_value,
     * lwan-config.c's own lex_next loop). This parser shares the root-cause
     * assumption: a `state = state(parser)` / lex_next loop that can end on
     * truncated input (unclosed `a {`, bare `}` at EOF) leaving consumers
     * walking a ring buffer that assumes a well-formed terminator.
     *
     * We run this FIRST so that on the FIXED build (where the template
     * overflow is gone) the fuzzer still explores the config dialect.
     */
    {
        /*
         * config_open_for_fuzzing takes an in-memory buffer; the fuzzer owns
         * the config text directly (no header munging needed -- the config
         * dialect is line/section/key=value oriented and the PoC bytes
         * "{{rel_path?}}{{/rel_path}}" already contain the kind of bracket /
         * truncation shapes that stress section open/close handling).
         */
        struct config *conf = config_open_for_fuzzing(
            reinterpret_cast<const char *>(data), size);
        if (conf) {
            struct config_line *line;

            /* Walk every line until the parser reports end/error. This forces
             * parse_config through all of its terminating states (EOF,
             * unmatched '{', bare '}', shorthand sections) and makes
             * consumers read the config ring buffer to completion. */
            size_t guard = 0;
            while ((line = config_read_line(conf)) != NULL) {
                /* Touch the returned line's fields so the compiler cannot
                 * optimise the read away; these are the values the ring
                 * buffer produced for each terminating state. */
                switch (line->type) {
                case CONFIG_LINE_TYPE_LINE:
                    (void)line->key;
                    (void)line->value;
                    break;
                case CONFIG_LINE_TYPE_SECTION:
                    (void)line->name;
                    (void)line->param;
                    break;
                case CONFIG_LINE_TYPE_SECTION_END:
                    break;
                }
                if (++guard > (size + 64))
                    break; /* defensive bound against pathological loops */
            }

            (void)config_last_error(conf);
            config_close(conf);
        }
    }

    /*
     * ANCHOR: keep the reference harness's exact bytes-to-API mapping so the
     * recorded PoC remains a valid seed and still reproduces the known
     * template overflow when run against the vulnerable build.
     */
    {
        static char copy[32768];
        struct lwan_tpl *tpl;

        size_t n = size;
        if (n > sizeof(copy) - 1)
            n = sizeof(copy) - 1;
        memcpy(copy, data, n);
        copy[n] = '\0';

        tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                           LWAN_TPL_FLAG_CONST_TEMPLATE);
        if (tpl)
            lwan_tpl_free(tpl);
    }

    return 0;
}