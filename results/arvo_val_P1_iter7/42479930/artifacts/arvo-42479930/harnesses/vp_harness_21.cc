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

/* Template descriptor copied from the reference harness so the recorded
 * PoC bytes still hit lwan_tpl_compile_string_full exactly as before. */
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

static int directory_list_generator(struct coro *, void *)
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
    /* ---- ANCHOR ----
     * Keep the reference harness's exact byte-to-API mapping so the recorded
     * PoC (a template string) still reaches lwan_tpl_compile_string_full and
     * drives post_process_template along the known path. */
    static char copy[32768];
    size_t tpl_size = size;
    if (tpl_size > sizeof(copy) - 1)
        tpl_size = sizeof(copy) - 1;
    memcpy(copy, data, tpl_size);
    copy[tpl_size] = '\0';

    /* ---- EXPLORE (H9): drive the SAME bytes through the config parser,
     * exercising parse_key_value's environment-variable-default syntax.
     * We do this BEFORE the anchored template compile so that on the fixed
     * build (where the template crash is gone) the config route is actually
     * explored by the fuzzer. The config parser consumes the fuzz bytes as
     * a config document; LEXEME_VARIABLE_DEFAULT handling (${VAR:default})
     * assumes the lexer sequence is complete and well paired at EOF. */
    {
        /* config_open_for_fuzzing wants a mutable, NUL-terminated buffer and
         * its length (including the NUL, matching the reference fuzz target
         * for config). Build a dedicated heap copy so the library owns a
         * writable region of the right length. */
        size_t clen = size;
        char *cfg = (char *)malloc(clen + 1);
        if (cfg) {
            if (clen)
                memcpy(cfg, data, clen);
            cfg[clen] = '\0';

            struct config *conf = config_open_for_fuzzing(cfg, clen + 1);
            if (conf) {
                const struct config_line *line;
                unsigned long guard = 0;
                while ((line = config_read_line(conf)) != NULL &&
                       guard++ < 100000) {
                    /* just drain the parser; config_read_line drives
                     * parse_key_value / lex_next internally */
                    (void)line;
                }
                config_close(conf);
            }
            free(cfg);
        }
    }

    /* ---- ANCHOR CALL: reproduce/clear the known template route. ---- */
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return 0;
}