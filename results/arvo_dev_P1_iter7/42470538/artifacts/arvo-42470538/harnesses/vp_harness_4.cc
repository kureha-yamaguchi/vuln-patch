#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: bin_pe_versioninfo route into r_str_utf16_to_utf8.
//
// Root cause: r_str_utf16_to_utf8 trusts a file-controlled len_src and reads
// UTF-16 bytes at a buffer-relative pointer without verifying the range lies
// within the mapped buffer. The mdmp sections() path was the PoC, but the
// PE version-info resource path (bin_pe_versioninfo) hands resource-derived
// UTF-16 lengths into the same helper. If the resource's StringFileInfo/value
// length fields exceed the mapped resource extent, the same overread happens.
//
// This harness builds a PE container in-memory (so the fuzzer starts inside the
// PE dialect), then drives the version-info parse through a DIFFERENT public
// route than the reference harness: it opens the buffer via a fresh RBin over
// an RIO (r_bin_load_io), then issues the info/resource commands that make the
// PE plugin walk resources and call r_str_utf16_to_utf8.
//
// The fuzzer owns the resource size/length bytes: we splice the fuzz payload
// directly into the region where the PE resource directory / version resource
// lives, so mutations vary the attacker-controlled length fields that feed
// len_src. We do NOT clamp them.

static void ensure_init(void) {
    // nothing global needed; r_core_new initialises subsystems per instance
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 8) {
        return 0;
    }

    // Build a minimal PE-ish container and splice the fuzz payload after the
    // header region. The PE plugin's magic detection keys on "MZ" + a PE
    // header at e_lfanew. We provide a fixed DOS stub + PE signature so the
    // plugin selects itself, then let the remaining fuzz bytes drive the
    // optional header / data directories / resource section contents.
    //
    // We keep the construction lossless with respect to the fuzzed bytes: the
    // whole (data,size) payload is copied in after a small fixed prefix so the
    // recorded PoC (an MDMP/ELF blob) is still passed through meaningfully and
    // the fuzzer can discover the PE resource layout via mutation.

    const size_t prefix = 0x40;
    size_t total = prefix + size;
    unsigned char *buf = (unsigned char *) malloc(total);
    if (!buf) {
        return 0;
    }
    memset(buf, 0, prefix);

    // DOS magic
    buf[0] = 'M';
    buf[1] = 'Z';
    // e_lfanew at offset 0x3c -> point into the fuzzed region at prefix
    // so the fuzzer controls the PE header / optional header / data dirs.
    unsigned int e_lfanew = (unsigned int) prefix;
    buf[0x3c] = (unsigned char) (e_lfanew & 0xff);
    buf[0x3d] = (unsigned char) ((e_lfanew >> 8) & 0xff);
    buf[0x3e] = (unsigned char) ((e_lfanew >> 16) & 0xff);
    buf[0x3f] = (unsigned char) ((e_lfanew >> 24) & 0xff);

    // Copy fuzzed payload (which the fuzzer will mutate into a PE header,
    // resource directory, and version-info resource with attacker-controlled
    // length fields) right at e_lfanew.
    memcpy(buf + prefix, data, size);

    RCore *core = r_core_new();
    if (!core) {
        free(buf);
        return 0;
    }

    // Open an in-memory buffer; write our PE container into it.
    r_core_cmdf(core, "o malloc://%zu", total);
    r_io_write_at(core->io, 0, buf, total);

    // NEW ROUTE: drive bin loading directly through r_bin_load_io over the
    // current fd, rather than only through the generic "oba" path. This is the
    // r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes ->
    // r_bin_object_new -> r_bin_object_set_items chain the crash lives in,
    // entered via a public bin API that the reference harness does not call.
    if (core->io && core->bin) {
        int fd = r_io_fd_get_current(core->io);
        if (fd >= 0) {
            // Route A: explicit bin load over the fd.
            r_bin_load_io(core->bin, fd, 0, 0, 0, 0, NULL);
        }
    }

    // Also go through the "oba" attach to be sure a bin object exists.
    r_core_cmd0(core, "oba 0");

    // Now drive the PE version-info / resource parsing paths. These info
    // commands walk the bin plugin's info/resource handlers, which for PE
    // reach bin_pe_versioninfo -> r_str_utf16_to_utf8 with resource-derived
    // UTF-16 lengths. We issue several resource/version-info oriented commands
    // so that the resource walk (and its unchecked len_src) is exercised.
    r_core_cmd0(core, "i");       // general info
    r_core_cmd0(core, "iV");      // version info (PE VS_VERSIONINFO)
    r_core_cmd0(core, "iVj");     // version info, json path (different formatter)
    r_core_cmd0(core, "iR");      // resources
    r_core_cmd0(core, "ir");      // relocs/resources path variant

    r_core_free(core);
    free(buf);
    return 0;
}