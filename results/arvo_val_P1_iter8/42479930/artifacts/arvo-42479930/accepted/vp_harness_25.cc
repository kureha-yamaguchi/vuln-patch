#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"

/* Config fuzzing entry points (parallel parser site, H8). */
struct config *config_open_for_fuzzing(const uint8_t *data, size_t len);
const struct config_line *config_read_line(struct config *conf);
void config_close(struct config *conf);
bool config_error(struct config *conf, const char *fmt, ...);
}

/* Template descriptor mirrors the reference harness so the recorded PoC
 * remains a valid seed for the anchored compile path. */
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
     * H8: drive the SAME fuzz bytes through the parallel config parser
     * (parse_config / lex_next state machine in lwan-config.c). Its
     * state loop can terminate without a well-formed terminator item
     * (unclosed section `a {`, bare `}` at EOF), mirroring the template
     * parser's missing-sentinel assumption. We walk config_read_line
     * until exhaustion, consuming every line the ring buffer yields, so
     * the parser's end-of-input handling is fully exercised.
     *
     * This is the NEW ROUTE (config_open_for_fuzzing / config_read_line /
     * config_close are not called by any accepted harness). We run it
     * BEFORE the anchored template compile so that on the fixed build the
     * whole harness runs and the fuzzer explores the config dialect.
     */
    {
        struct config *conf = config_open_for_fuzzing(data, size);
        if (conf) {
            const struct config_line *line;
            int guard = 0;

            /* Loop until config_read_line signals end-of-input. Bound the
             * iteration count defensively so a pathological input cannot
             * spin the harness (it must not hang the fuzzer). */
            while ((line = config_read_line(conf)) != NULL) {
                /* Touch the discriminant the library guarantees to set so
                 * the read is not elided; we do not guess other members. */
                volatile int t = (int)line->type;
                (void)t;

                if (++guard > (1 << 20))
                    break;
            }

            config_close(conf);
        }
    }

    /*
     * Anchor: feed the identical bytes (NUL-terminated copy, no re-encoding)
     * to the template compile path so the recorded PoC still reaches
     * post_process_template through lwan_tpl_compile_string_full.
     */
    {
        static char copy[32768];
        size_t n = size;

        if (n > sizeof(copy) - 1)
            n = sizeof(copy) - 1;
        memcpy(copy, data, n);
        copy[n] = '\0';

        struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
            copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
        if (tpl)
            lwan_tpl_free(tpl);
    }

    return 0;
}