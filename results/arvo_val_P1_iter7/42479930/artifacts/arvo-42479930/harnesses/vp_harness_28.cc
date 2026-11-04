#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/* Forward declarations of the config parser public/fuzz API.
 * These match the vulnerable checkout's signatures exactly; we only
 * forward-declare the opaque structs so we never redefine project types. */
extern "C" {
struct config;
struct config_line;

struct config *config_open_for_fuzzing(const uint8_t *data, size_t len);
const struct config_line *config_read_line(struct config *conf);
void config_close(struct config *conf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Route the raw fuzz bytes straight into the config parser.
     *
     * config_open_for_fuzzing() takes (const uint8_t *, len) and reads the
     * buffer as an in-memory config file. Driving the whole PoC byte range
     * through config_read_line() exercises the parallel parser in
     * lwan-config.c: lex_next(), the lexeme ring buffer, and parse_key_value,
     * which shares the "lexer sequence is complete and well paired at EOF"
     * assumption with the template parser that crashed. A truncated
     * `k = ${VAR:` or `a b c = ${X:` reaches parse_key_value's second
     * lex_next() with no following LEXEME_STRING.
     *
     * The buffer passed to config_open_for_fuzzing must be mutable-safe and
     * sized len; we give it a private copy of the fuzz bytes so no byte is
     * consumed or re-encoded. */
    uint8_t *buf = (uint8_t *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    struct config *conf = config_open_for_fuzzing(buf, size);
    if (conf) {
        unsigned guard = 0;
        while (config_read_line(conf) != nullptr && guard++ < 100000) {
            /* drain all lines: each key=value line drives parse_key_value,
             * each section bracket drives the open/close pairing logic */
        }
        config_close(conf);
    }

    free(buf);
    return 0;
}