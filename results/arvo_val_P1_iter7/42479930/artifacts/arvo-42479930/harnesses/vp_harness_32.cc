#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-config.h"
}

// H9: parse_key_value in lwan-config.c.
//
// Route: config_open_for_fuzzing() + config_read_line() loop, driving the
// config lexer / parse_key_value env-variable-default path
// (`k = ${VAR:default}`, truncated `k = $`, `a b c = ${X:`), which trusts
// the lexer sequence to be complete and well paired at EOF -- the same
// "opener/closer agree" assumption the template parser violated.
//
// We feed the raw fuzz bytes straight into the config parser (no re-encoding,
// no prefix) so mutation of the seed explores the config dialect, and we add a
// metamorphic oracle no sanitizer performs: config_read_line() must never
// return a line whose type is outside the known enum, and a LINE-type entry
// must always expose a non-NULL key, and a SECTION-type entry a non-NULL name.
// A violation means the lexer handed parse_key_value / the section parser a
// state its invariants forbid.

static void drive(const uint8_t *data, size_t size)
{
    struct config *conf = config_open_for_fuzzing(data, size);
    if (!conf)
        return;

    const struct config_line *line;
    unsigned long guard = 0;

    while ((line = config_read_line(conf)) != NULL) {
        switch (line->type) {
        case CONFIG_LINE_TYPE_LINE:
            // parse_key_value produced this; key must be a real string.
            if (line->key == NULL) {
                fprintf(stderr,
                        "[oracle:h9-line-null-key] CONFIG_LINE_TYPE_LINE with NULL key\n");
                abort();
            }
            // value may be empty but must be a valid pointer.
            if (line->value == NULL) {
                fprintf(stderr,
                        "[oracle:h9-line-null-value] CONFIG_LINE_TYPE_LINE with NULL value\n");
                abort();
            }
            break;
        case CONFIG_LINE_TYPE_SECTION_START:
            if (line->name == NULL) {
                fprintf(stderr,
                        "[oracle:h9-section-null-name] SECTION_START with NULL name\n");
                abort();
            }
            break;
        case CONFIG_LINE_TYPE_SECTION_END:
            break;
        default:
            fprintf(stderr,
                    "[oracle:h9-bad-line-type] config_read_line returned type %d\n",
                    (int)line->type);
            abort();
        }

        if (++guard > 200000)
            break;
    }

    config_close(conf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    // Primary route: feed the fuzz bytes verbatim to the config parser so the
    // lexer drives parse_key_value / the section parser directly.
    drive(data, size);

    // Secondary: splice the fuzz bytes into the fields that matter for the
    // environment-variable-default syntax (`key = ${VAR:default}`), seeding the
    // fuzzer inside the right dialect. First byte selects the template so
    // mutation can reach several carve points without discovering them.
    if (size >= 1) {
        uint8_t sel = data[0];
        const uint8_t *body = data + 1;
        size_t blen = size - 1;

        // Build a small key=value document with the fuzz payload spliced into
        // the value position after an env-default opener. The trailing lack of
        // a closer / string is exactly the "sequence incomplete at EOF" case
        // parse_key_value trusts not to happen.
        static char buf[65536];
        size_t n = 0;

        const char *prefix;
        switch (sel & 3) {
        case 0: prefix = "k = ${"; break;        // -> ${payload...  (maybe no ':' / no '}')
        case 1: prefix = "a b c = ${X:"; break;  // -> default value = payload, maybe no '}'
        case 2: prefix = "k = $"; break;          // -> truncated variable
        default: prefix = "k = ${HOME:"; break;   // -> default for existing env var
        }

        size_t plen = strlen(prefix);
        if (plen < sizeof(buf)) {
            memcpy(buf, prefix, plen);
            n = plen;

            size_t avail = sizeof(buf) - n;
            size_t take = blen < avail ? blen : avail;
            memcpy(buf + n, body, take);
            n += take;

            drive(reinterpret_cast<const uint8_t *>(buf), n);
        }
    }

    return 0;
}