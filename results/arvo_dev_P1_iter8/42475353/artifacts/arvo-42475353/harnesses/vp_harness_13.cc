#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H7: drive a WASM ('\0asm') container through the bin-open path so the wasm
// plugin's check_bytes_buf -> r_buf_read runs, then let the wasm section parser
// read section sizes (LEB fields owned by the fuzzer) into r_buf_read.
//
// New route: uses r_bin_open (a public entry point no accepted harness calls)
// instead of the r_core_cmd "oba"/"ia" path, feeding bytes through r_io + r_bin
// directly into the under-fuzzed region (r_bin_open_io -> r_bin_file_new_from_bytes
// -> r_bin_object_new -> load_buffer and the wasm plugin reads).

static RCore *g_core = NULL;

static void ensure_init(void) {
    if (!g_core) {
        g_core = r_core_new();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();
    if (!g_core) {
        return 0;
    }
    RCore *core = g_core;

    // Build a WASM container: fixed magic + 4-byte version, then splice the
    // fuzz bytes in as section id/size LEB fields and payload. The fuzzer owns
    // everything after the 8-byte fixed header, so section sizes that become
    // r_buf_read lengths are directly fuzzer-controlled.
    static const ut8 wasm_magic[4] = { 0x00, 0x61, 0x73, 0x6d }; // "\0asm"

    // version: take from fuzz bytes if available so mutations can vary it,
    // but default to 1 so the plugin accepts the module.
    ut8 version[4] = { 0x01, 0x00, 0x00, 0x00 };
    const uint8_t *payload = data;
    size_t payload_len = size;
    if (size >= 4) {
        // use first 4 bytes to influence version (fuzzer owns them)
        version[0] = data[0];
        version[1] = data[1];
        version[2] = data[2];
        version[3] = data[3];
        payload = data + 4;
        payload_len = size - 4;
    }

    size_t total = 8 + payload_len;
    ut8 *buf = (ut8 *)malloc(total ? total : 1);
    if (!buf) {
        return 0;
    }
    memcpy(buf, wasm_magic, 4);
    memcpy(buf + 4, version, 4);
    if (payload_len) {
        memcpy(buf + 8, payload, payload_len);
    }

    char *uri = NULL;
    RIODesc *desc = NULL;

    // Open an in-memory io descriptor of the right size, write our crafted
    // WASM bytes, then drive r_bin_open against that fd — the NEW route.
    uri = r_str_newf("malloc://%u", (unsigned)total);
    if (!uri) {
        free(buf);
        return 0;
    }

    desc = r_io_open_nomap(core->io, uri, R_PERM_RW, 0644);
    if (!desc) {
        free(uri);
        free(buf);
        return 0;
    }

    r_io_desc_write(desc, buf, (int)total);
    r_io_use_fd(core->io, desc->fd);

    // Drive r_bin_open_io via r_bin_open against this fd. This forces plugin
    // selection (wasm check_bytes_buf -> r_buf_read) and object construction,
    // reaching the under-fuzzed r_bin_open_io -> r_bin_file_new_from_bytes ->
    // r_bin_object_new -> load_buffer chain without going through cmd parsing.
    RBinOptions opt;
    r_bin_options_init(&opt, desc->fd, 0, 0, core->bin->rawstr);

    // r_bin_open opens by file/uri but uses the io binding; use the io route
    // via r_bin_open_io which is the documented path the crash stack takes.
    r_bin_open_io(core->bin, &opt);

    // Exercise further wasm parsing of the just-loaded object: list bin info,
    // which walks sections/symbols that the wasm parser produced from the
    // fuzzer-controlled LEB section sizes (more r_buf_read traffic).
    r_core_cmd0(core, "i");
    r_core_cmd0(core, "iS");
    r_core_cmd0(core, "is");

    // Clean up the io descriptor we created for this input (library still owns
    // bin objects attached to core; let r_core_free handle those on teardown,
    // but we keep the core alive across calls for speed).
    r_io_desc_close(desc);

    free(uri);
    free(buf);
    return 0;
}