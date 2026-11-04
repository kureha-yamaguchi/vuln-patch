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

/*
 * H9: parse_key_value in src/lib/lwan-config.c
 *
 * Root cause (shared with the template parser crash): the config parser
 * trusts that the lexer's token sequence is complete and well-paired at
 * EOF.  parse_key_value drains the lexeme ring buffer, then for a
 * LEXEME_VARIABLE_DEFAULT it calls lex_next again and assumes the next
 * lexeme exists and is a string.  A truncated key=value line with an
 * environment-variable default such as "k = ${HOME:" or "k = $" drives
 * that same "the token stream is complete and well formed" assumption.
 *
 * Route-in: config_open_for_fuzzing + config_read_line loop, which runs
 * the real config lexer/state-machine (lex_next, parse_key_value, ...).
 * This is a sibling entry point to the template parser and reaches none
 * of the template crash frames, so it opens a genuinely new route.
 *
 * The whole config text is carved from the fuzz bytes; we prepend a
 * fixed seed-shaped header so the fuzzer starts inside the key=value
 * "${VAR:default}" dialect instead of having to rediscover it.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Build the config document in memory from the fuzz bytes.
     *
     * We splice the fuzz bytes directly in so the fuzzer owns the
     * controlling fields (key name, the ${...:...} default expression,
     * truncation point, etc.).  The seed prefix biases the first byte of
     * the dialect; everything after it is attacker-controlled. */
    static const char prefix[] = "k = ${HOME:";
    const size_t prefix_len = sizeof(prefix) - 1;

    size_t total = prefix_len + size;
    char *doc = (char *)malloc(total + 1);
    if (!doc)
        return 0;

    memcpy(doc, prefix, prefix_len);
    if (size)
        memcpy(doc + prefix_len, data, size);
    doc[total] = '\0';

    struct config *conf = config_open_for_fuzzing((const uint8_t *)doc, total);
    if (conf) {
        struct config_line line;
        unsigned int guard = 0;

        /* Drain the config: this is what actually runs the key=value and
         * ${VAR:default} state functions through lex_next. */
        while (config_read_line(conf, &line) && guard++ < 100000) {
            /* touch the fields the parser populated so reads are forced */
            volatile int t = (int)line.type;
            (void)t;
        }

        config_close(conf);
    }

    /* Second variant: feed the fuzz bytes WITHOUT the seed prefix, so the
     * fuzzer can also reach other config line types / section pairing from
     * a raw start. */
    if (size) {
        char *doc2 = (char *)malloc(size + 1);
        if (doc2) {
            memcpy(doc2, data, size);
            doc2[size] = '\0';

            struct config *conf2 =
                config_open_for_fuzzing((const uint8_t *)doc2, size);
            if (conf2) {
                struct config_line line2;
                unsigned int guard2 = 0;
                while (config_read_line(conf2, &line2) && guard2++ < 100000) {
                    volatile int t = (int)line2.type;
                    (void)t;
                }
                config_close(conf2);
            }
            free(doc2);
        }
    }

    free(doc);
    return 0;
}