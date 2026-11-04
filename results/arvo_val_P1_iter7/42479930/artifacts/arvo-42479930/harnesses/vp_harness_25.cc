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

// Drive the config parser (lwan-config.c) along the parse_key_value /
// LEXEME_VARIABLE_DEFAULT route (H9). This is the sibling parser to the
// template parser: same lex_next loop + state-machine design, and it trusts
// the lexeme sequence to be complete and well-paired at EOF. We build a
// "key = ${...}" container in the harness and splice the fuzz bytes into the
// value field so the parser enters the environment-variable-default branch
// and calls lex_next again, trusting the next lexeme to exist.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    // Carve a one-byte selector so the fuzzer can flip between a few
    // container shapes around the env-var-default syntax. Give it the whole
    // range of the first byte.
    uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    // Build the config text in a heap buffer. The fixed header bytes make the
    // config lexer take the key=value / ${...} branch; the fuzz bytes go into
    // the variable name / default-value field that parse_key_value trusts.
    static const char *prefixes[] = {
        "k = ${",          // name then ':' then default, possibly truncated
        "a b c = ${X:",    // multi-key join, then default value payload
        "k = ${VAR:",      // default value payload directly
        "key = $",         // truncated variable sigil at EOF
        "k = ${HOME:",     // known env var, default from payload
        "s {\n  k = ${",   // nested section with env default
    };
    const size_t nprefix = sizeof(prefixes) / sizeof(prefixes[0]);
    const char *prefix = prefixes[sel % nprefix];
    size_t prelen = strlen(prefix);

    // Total: prefix + payload + a small trailing region (closing brace/newline)
    size_t total = prelen + plen + 8;
    char *buf = (char *)malloc(total);
    if (!buf)
        return 0;

    size_t off = 0;
    memcpy(buf + off, prefix, prelen);
    off += prelen;
    memcpy(buf + off, payload, plen);
    off += plen;

    // Append a closing sequence; the fuzzer can still mutate the payload so
    // the lexer sees a truncated or mismatched tag before this runs.
    buf[off++] = '}';
    buf[off++] = '\n';
    buf[off++] = '\0';

    size_t cfg_len = off; // includes the NUL

    struct config *conf = config_open_for_fuzzing((const uint8_t *)buf, cfg_len);
    if (conf) {
        const struct config_line *line;
        unsigned int guard = 0;
        while ((line = config_read_line(conf)) && guard++ < 100000) {
            // Just drain the lines; config_read_line drives parse_key_value /
            // lex_next internally, which is the route we want to exercise.
            (void)line;
        }
        config_close(conf);
    }

    // Second pass: feed the raw fuzz bytes directly to the config parser too,
    // so mutations that already look like config syntax are explored without
    // our container wrapper.
    {
        char *raw = (char *)malloc(size + 1);
        if (raw) {
            memcpy(raw, data, size);
            raw[size] = '\0';
            struct config *conf2 =
                config_open_for_fuzzing((const uint8_t *)raw, size + 1);
            if (conf2) {
                const struct config_line *line2;
                unsigned int guard2 = 0;
                while ((line2 = config_read_line(conf2)) && guard2++ < 100000) {
                    (void)line2;
                }
                config_close(conf2);
            }
            free(raw);
        }
    }

    free(buf);
    return 0;
}