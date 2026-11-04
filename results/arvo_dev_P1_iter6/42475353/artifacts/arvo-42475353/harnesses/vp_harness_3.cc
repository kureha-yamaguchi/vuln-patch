#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H3: consume_r (WASM) — drive a crafted WASM container through the public
// bin API so wasm parsing calls consume_r with a file-controlled `max`, the
// same trust-the-file-length pattern that feeds r_buf_read a bad length.
//
// Route differs from the accepted set: we build a '\0asm' container in the
// harness and open it through r_bin_open (a public entry point NOT yet
// exercised), then walk the bin sections via r_core_cmd0 "ia"-style queries.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static RCore *core = NULL;
    if (!core) {
        core = r_core_new();
        if (!core) {
            return 0;
        }
    }

    // Build a WASM container: 4-byte magic "\0asm" + version 0x01000000,
    // then splice the fuzz bytes as section id/length/body so the wasm
    // parser's consume_r sees a file-controlled `max`.
    // Header is 8 bytes; remainder is fuzzer-owned section stream.
    size_t total = 8 + size;
    ut8 *buf = (ut8 *)malloc(total ? total : 1);
    if (!buf) {
        return 0;
    }
    buf[0] = 0x00;
    buf[1] = 0x61; // 'a'
    buf[2] = 0x73; // 's'
    buf[3] = 0x6d; // 'm'
    buf[4] = 0x01;
    buf[5] = 0x00;
    buf[6] = 0x00;
    buf[7] = 0x00;
    if (size) {
        memcpy(buf + 8, data, size);
    }

    // Create an in-memory file and write the crafted container into it.
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "o malloc://%zu", total);
    r_core_cmd0(core, cmd);
    r_io_write_at(core->io, 0, buf, total);

    // Open the bin via the public r_bin_open entry point (not exercised by
    // the accepted set), forcing the "wasm" plugin so detection/consume_r
    // runs on our container regardless of magic ambiguity.
    if (core->io && core->io->desc) {
        RBinOptions opt;
        r_bin_options_init(&opt, core->io->desc->fd, 0, 0, core->bin->rawstr);
        opt.pluginname = (char *)"wasm";
        // Drive the wasm parser (consume_r path) through the public API.
        r_bin_open_io(core->bin, &opt);
    }

    // Also drive it generically so auto-detected wasm parsing is exercised,
    // and walk sections/symbols to force section-length consumption paths.
    r_core_cmd0(core, "oba 0");
    r_core_cmd0(core, "iS");
    r_core_cmd0(core, "is");
    r_core_cmd0(core, "ia");

    free(buf);
    return 0;
}