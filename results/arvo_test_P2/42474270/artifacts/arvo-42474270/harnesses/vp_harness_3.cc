#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stdio.h>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    RCore *r = r_core_new();
    if (!r) {
        return 0;
    }

    // Anchor: keep the reference harness's bytes-to-API mapping.
    // Open a malloc:// backing of the input size and write the raw PoC bytes.
    char uri[64];
    snprintf(uri, sizeof(uri), "malloc://%zu", size);

    RIODesc *desc = r_io_open(r->io, uri, R_PERM_RW, 0644);
    if (!desc) {
        r_core_free(r);
        return 0;
    }
    r_io_write_at(r->io, 0, data, size);

    // NEW ROUTE: drive the parsed state through r_core_bin_load(), a public
    // entry point NOT used by the accepted harnesses. This reaches info()
    // and r_bin_object_set_items() -> Elf_(r_bin_elf_compiler) via a path
    // distinct from the cmd_open_bin / r_bin_open_io chain. r_core_bin_load
    // internally calls r_core_cmd(".is*") etc., exercising more of the region.
    r_core_bin_load(r, NULL, UT64_MAX);

    // Also exercise a rebase, which re-runs r_bin_object_set_items() a second
    // time (re-entrant use of the touched region) — a route the reference
    // harness never takes.
    r_core_bin_rebase(r, 0x8000);

    // And directly request the compiler/info extraction through the command
    // interface, hitting the ELF .comment parsing path again on the same
    // parsed object.
    r_core_cmd0(r, "iI");
    r_core_cmd0(r, "ia");

    r_core_free(r);
    return 0;
}