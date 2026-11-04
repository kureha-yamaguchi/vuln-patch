#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
#include "lwan-config.h"
}

/* Fuzz-only entry point declared in the project's build; matches the
 * signature reported by the compiler. The struct config / struct config_line
 * types and config_read_line / config_close all come from lwan-config.h. */
extern "C" struct config *config_open_for_fuzzing(const uint8_t *data,
                                                  size_t len);

/*
 * H9: parse_key_value in src/lib/lwan-config.c.
 *
 * Root cause (shared with the template parser): the parser trusts the
 * lexer/lexeme sequence to be complete and well-paired at EOF. parse_key_value
 * drains the lexeme ring buffer to build a key, then on LEXEME_VARIABLE_DEFAULT
 * calls lex_next AGAIN and trusts the next lexeme to exist and be a string.
 * Env-var default syntax `k = ${VAR:default}` and truncations of it drive this
 * site. This is a wholly different entry point (config parser) from the
 * template compile path, exercising config_open_for_fuzzing / config_read_line
 * / config_close against the same "opener/closer agree at EOF" assumption.
 *
 * We still feed the raw PoC bytes straight into the config parser (no byte
 * split, no prefix), so the recorded template PoC also exercises this path.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* config_open_for_fuzzing wants (const uint8_t *, len); it keeps ownership
     * of an internal copy. Feed the raw fuzz bytes directly. */
    struct config *conf = config_open_for_fuzzing(data, size);
    if (!conf)
        return 0;

    const struct config_line *line;
    int guard = 0;
    while ((line = config_read_line(conf)) != NULL && guard++ < 100000) {
        /* Touch the parsed line fields so the compiler cannot elide the walk
         * and so any corrupt pointer the parser handed back is dereferenced. */
        switch (line->type) {
        case CONFIG_LINE_TYPE_LINE:
            if (line->key) {
                volatile size_t kl = strlen(line->key);
                (void)kl;
            }
            if (line->value) {
                volatile size_t vl = strlen(line->value);
                (void)vl;
            }
            break;
        case CONFIG_LINE_TYPE_SECTION:
            if (line->key) {
                volatile size_t kl = strlen(line->key);
                (void)kl;
            }
            if (line->value) {
                volatile size_t vl = strlen(line->value);
                (void)vl;
            }
            break;
        case CONFIG_LINE_TYPE_SECTION_END:
            break;
        }
    }

    config_close(conf);

    return 0;
}