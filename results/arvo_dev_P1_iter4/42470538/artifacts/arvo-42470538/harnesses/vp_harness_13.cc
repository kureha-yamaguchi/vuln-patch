#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H1: drive mdmp ('MDMP') bytes into r_bin_object_set_items -> cp->sections,
// which hands an unchecked UTF-16 string pointer/length to r_str_utf16_to_utf8.
// New route: reach r_bin_load_io2 via the public r_bin_load / r_bin_reload
// entry points (not exercised by accepted harnesses), on an in-memory fd,
// keeping the reference harness's byte-to-API mapping for the PoC anchor.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    RCore *r = r_core_new();
    if (!r) {
        return 0;
    }

    // Same byte-to-API mapping as the reference harness: an in-memory file
    // sized to the input, with the raw bytes written at offset 0. This makes
    // the recorded PoC a valid seed for the mdmp plugin selection.
    r_core_cmdf(r, "o malloc://%d", (int)size);
    r_io_write_at(r->io, 0, data, size);

    // Resolve the current fd for the malloc:// descriptor we just opened.
    int fd = r_io_fd_get_current(r->io);
    if (fd >= 0) {
        // NEW ROUTE #1: r_bin_load() is a public entry point into
        // r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes ->
        // r_bin_object_new -> r_bin_object_set_items -> cp->sections.
        // Carve a base address from the tail of the fuzz input so libFuzzer
        // can vary the RVA/offset computations the plugin derives against the
        // buffer size (the controlling field for the overread). Do NOT clamp.
        ut64 baddr = 0;
        if (size >= 8) {
            memcpy(&baddr, data + size - 8, 8);
        }
        // rawstr toggled from a fuzz byte so string scanning branches vary.
        int rawstr = (int)(data[size - 1] & 1);

        // Let the mdmp plugin be auto-selected by bytes; pass our fd.
        r_bin_load(r->bin, NULL, baddr, 0, 0, fd, rawstr);

        // NEW ROUTE #2: r_bin_reload() re-enters r_bin_load_io for the same
        // fd, re-making the "in-file RVA fits in buf" assumption on a second
        // pass (H6: assumption re-made on every entry point).
        r_bin_reload(r->bin, fd, baddr);
    }

    // ANCHOR: reproduce the reference harness's exact trigger path last, so on
    // a fixed build (where the known crash is gone) the new routes above have
    // already run and the fuzzer can explore from there.
    r_core_cmd0(r, "oba 0");

    r_core_free(r);
    return 0;
}