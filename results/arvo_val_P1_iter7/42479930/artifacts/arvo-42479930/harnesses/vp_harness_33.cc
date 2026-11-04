#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"

/* Public fuzzing entry points for the config parser. These are declared in
 * the project's own headers used by the config fuzzer target; declare the
 * exact signatures the compiler reported so we link against the real API. */
struct config;
struct config_line;
struct config *config_open_for_fuzzing(const uint8_t *data, size_t len);
const struct config_line *config_read_line(struct config *conf);
void config_close(struct config *conf);
}

/*
 * H9 route: drive the lwan CONFIG parser (a different parser than the
 * template parser, in src/lib/lwan-config.c) through its public fuzzing
 * entry points config_open_for_fuzzing / config_read_line / config_close.
 *
 * This reaches parse_key_value, which processes `key = ${VAR:default}`
 * syntax by calling lex_next again and trusting the next lexeme to exist
 * and be a string -- the same "the lexer sequence is complete and well
 * paired at EOF" assumption the template parser violated.
 *
 * The fuzzer owns all bytes: we simply feed (data,size) straight into the
 * config parser and drain every line. We build a container that steers the
 * parser into the key=value / environment-default dialect by prepending a
 * fixed well-formed line, then splicing the fuzz bytes after it so mutation
 * explores truncated `${`, missing default strings, unpaired brackets, etc.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Prefix that primes the key=value dialect with an env-var default. The
     * trailing newline makes the fuzz bytes start on a fresh logical line, so
     * mutations land squarely in parse_key_value's territory. */
    static const char prefix[] = "k = ${HOME:x}\n";
    const size_t prefix_len = sizeof(prefix) - 1;

    /* Cap total size to keep per-input work small/fast. */
    size_t use = size;
    if (use > 65536)
        use = 65536;

    size_t total = prefix_len + use;
    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (!buf)
        return 0;

    memcpy(buf, prefix, prefix_len);
    if (use)
        memcpy(buf + prefix_len, data, use);

    struct config *conf = config_open_for_fuzzing(buf, total);
    if (conf) {
        unsigned long guard = 0;
        while (config_read_line(conf) != NULL) {
            if (++guard > 1000000)
                break;
        }
        config_close(conf);
    }
    free(buf);

    /*
     * Second pass: feed the RAW fuzz bytes with NO prefix. This preserves a
     * direct byte-to-API mapping so the fuzzer can drive the config parser
     * with completely controlled content (truncated `${`, `a b c = ${X:`,
     * unmatched section brackets, etc.) and reach parse_key_value /
     * parse_config / the section-pairing logic from a clean start.
     */
    if (use) {
        struct config *conf2 = config_open_for_fuzzing(data, use);
        if (conf2) {
            unsigned long guard2 = 0;
            while (config_read_line(conf2) != NULL) {
                if (++guard2 > 1000000)
                    break;
            }
            config_close(conf2);
        }
    }

    return 0;
}