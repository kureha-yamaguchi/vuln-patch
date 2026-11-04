#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: drive an IDA FLIRT (IDASGN) signature buffer into the flirt_parse /
// parse_vN_header chain, where header-controlled lengths reach r_buf_read.
// New route: the "zfs" / "zo" signature-load command path through the public
// RCore command API (r_core_cmd0 / r_core_cmdf), which no accepted harness
// exercises, plus a temp-file FLIRT signature load.

static RCore *G = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!G) {
        G = r_core_new();
        if (!G) {
            return 0;
        }
    }
    RCore *core = G;

    // --- Build the FLIRT container in the harness ---
    // "IDASGN" magic + a version byte selecting v6/v7/v8/v9/v10 header parsing,
    // then splice the fuzz bytes into the fields parse_vN_header consumes.
    static const ut8 magic[6] = { 'I', 'D', 'A', 'S', 'G', 'N' };

    // Version byte carved from the fuzzer so it can select every header dialect.
    ut8 version = 6;
    if (size >= 1) {
        // keep in the 5..10 range the parsers recognise, but let the fuzzer
        // freely select among them.
        version = (ut8)(5 + (data[0] % 6)); // 5..10
    }

    // Compose: magic | version | remaining fuzz payload (header + body).
    size_t payload = (size > 1) ? (size - 1) : 0;
    const uint8_t *rest = (size > 1) ? (data + 1) : data;

    size_t flen = sizeof(magic) + 1 + payload;
    ut8 *flirt = (ut8 *)malloc(flen ? flen : 1);
    if (!flirt) {
        return 0;
    }
    memcpy(flirt, magic, sizeof(magic));
    flirt[sizeof(magic)] = version;
    if (payload) {
        memcpy(flirt + sizeof(magic) + 1, rest, payload);
    }

    // --- Route A: in-memory RBuffer -> r_sign_is_flirt gate is covered already,
    // so instead drive via the signature-file command path which reaches
    // flirt_parse through the public RCore command dispatcher. ---

    // Write the FLIRT buffer to an io malloc:// backing and load it as a
    // signature through the "zo"/"zfs" command family (public API route).
    char fpath[64];
    // Create a fresh malloc file for the signature bytes.
    r_core_cmdf(core, "o malloc://%zu", flen);
    r_io_write_at(core->io, 0, flirt, flen);

    // Also persist to a temp file so the FLIRT loader (which opens a path and
    // calls flirt_parse on the RBuffer) sees the IDASGN container directly.
    snprintf(fpath, sizeof(fpath), "/tmp/ia_flirt_%p.sig", (void *)flirt);
    FILE *fp = fopen(fpath, "wb");
    if (fp) {
        if (flen) {
            fwrite(flirt, 1, flen, fp);
        }
        fclose(fp);

        // "zfs <file>" loads an IDA FLIRT signature file -> flirt_parse ->
        // parse_vN_header -> r_buf_read with header-controlled lengths.
        r_core_cmdf(core, "zfs %s", fpath);
        // alternate spelling / sibling command that also reaches the loader
        r_core_cmdf(core, "zo %s", fpath);
        r_core_cmd0(core, "zf.");

        unlink(fpath);
    }

    // --- Anchor path preserved: still exercise the generic bin + analysis
    // route so the reference PoC mapping remains valid if mutated back into a
    // PE. We feed the ORIGINAL (data,size) to the bin loader exactly as the
    // reference harness does, then run the same analysis command. ---
    r_core_cmdf(core, "o malloc://%zu", size);
    r_io_write_at(core->io, 0, data, size);
    r_core_cmd0(core, "oba 0");
    r_core_cmd0(core, "ia");

    free(flirt);

    // Reset file state between inputs to keep per-input work bounded and avoid
    // unbounded accumulation of opened files.
    r_core_cmd0(core, "o--");

    return 0;
}