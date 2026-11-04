#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H6: drive MDMP bytes into r_bin_object_new via alternate public entry points
// (r_bin_reload / r_bin_load_as) instead of the PoC's from_bytes route.
// These route-in functions are not reached by any accepted harness; they each
// end up constructing an RBinObject and calling r_bin_object_set_items ->
// sections -> r_str_utf16_to_utf8 on the attacker-controlled (possibly
// truncated) buffer, re-making the unchecked-RVA assumption on every entry.

static RCore *g_core = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

    // Initialise the library once.
    if (!g_core) {
        g_core = r_core_new ();
        if (!g_core) {
            return 0;
        }
    }
    RCore *core = g_core;

    // Build the MDMP container in the harness: force the magic/version so the
    // library takes the minidump plugin branch, then splice the fuzz bytes into
    // the body (stream directory offsets/counts and string RVAs) so the fuzzer
    // starts inside the right dialect. We keep the whole range controllable:
    // only the 4-byte "MDMP" magic is fixed, everything else is fuzzer-owned.
    size_t total = size;
    uint8_t *buf = (uint8_t *) malloc (total);
    if (!buf) {
        return 0;
    }
    memcpy (buf, data, total);
    // Fixed minidump magic so bin_mdmp check_bytes accepts it.
    buf[0] = 'M';
    buf[1] = 'D';
    buf[2] = 'M';
    buf[3] = 'P';
    // Leave buf[4..] entirely to the fuzzer (version, directory RVA/count, etc.)

    // Open an in-memory fd and write the crafted bytes, same bytes-to-API
    // mapping as the reference harness (no re-encoding, no length prefix).
    r_core_cmdf (core, "o malloc://%d", (int) total);
    r_io_write_at (core->io, 0, buf, total);

    int fd = r_io_fd_get_current (core->io);
    if (fd >= 0) {
        // NEW ROUTE 1: r_bin_load_as() -- public entry point into r_bin_load_io
        // -> r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new
        // -> set_items -> sections. Forces the "mdmp" plugin by name so the
        // minidump branch parses the fuzz-controlled directory/string RVAs.
        r_bin_load_as (core->bin, NULL, 0, 0, 0, fd, core->bin->rawstr, 0, "mdmp");

        // NEW ROUTE 2: r_bin_reload() -- another public entry point, re-enters
        // r_bin_load_io on the same fd/buffer, re-making the unchecked-RVA
        // assumption in r_bin_object_new on a second load path.
        r_bin_reload (core->bin, fd, 0);

        // NEW ROUTE 3: r_bin_load() -- generic public loader, exercises the
        // plugin-autodetect branch (r_bin_get_binplugin_by_bytes) into the
        // same object-construction / sections path.
        r_bin_load (core->bin, NULL, 0, 0, 0, fd, core->bin->rawstr);
    }

    // Also drive the parsed state deeper: force section enumeration through the
    // command path, which calls into the same sections() callback region.
    r_core_cmd0 (core, "ib");

    free (buf);

    // Reset bin state so each input starts fresh and we don't accumulate
    // binfiles across executions (keeps per-input work small and avoids
    // owning/freeing things the library still holds).
    r_bin_file_delete_all (core->bin);

    return 0;
}