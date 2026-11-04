#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H2: drive r_str_utf16_to_utf8 through the PE versioninfo path (iV / r_core_bin_info).
// bin_pe_versioninfo() hands resource-derived UTF-16 lengths into r_str_utf16_to_utf8;
// a length exceeding the real resource extent overreads the heap buffer -- same
// unchecked-length root cause as the mdmp sections() site, but a different dialect.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

    // ---- Route A: the ANCHOR -------------------------------------------------
    // Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
    // mdmp PoC still reaches the known site. Raw bytes -> malloc:// -> load bin.
    {
        RCore *r = r_core_new ();
        if (r) {
            r_core_cmdf (r, "o malloc://%d", (int)size);
            r_io_write_at (r->io, 0, data, size);
            r_core_cmd0 (r, "oba 0");
            // Exercise info/versioninfo too so a PE-typed PoC takes the PE path,
            // while an mdmp-typed PoC still hits sections() via ia/oba.
            r_core_cmd0 (r, "iV");
            r_core_cmd0 (r, "ia");
            r_core_free (r);
        }
    }

    // ---- Route B: EXPLORE -- build a PE container around the fuzz bytes ------
    // Emit a minimal MZ/PE header that steers r_bin_get_binplugin_by_bytes to the
    // PE plugin, then splice the fuzz payload into the body (where a .rsrc /
    // VS_VERSION_INFO block with a file-controlled Unicode string length lives).
    // The fuzzer owns the resource offset/length fields, so mutations drive
    // bin_pe_versioninfo -> r_str_utf16_to_utf8 with an out-of-range len_src.
    {
        // Layout: 0x40 DOS header, PE signature at e_lfanew (0x40).
        const size_t hdr = 0x200;
        size_t total = hdr + size;
        unsigned char *buf = (unsigned char *) calloc (1, total);
        if (buf) {
            // DOS header
            buf[0] = 'M'; buf[1] = 'Z';
            // e_lfanew at offset 0x3c -> point to PE sig at 0x40
            buf[0x3c] = 0x40; buf[0x3d] = 0x00; buf[0x3e] = 0x00; buf[0x3f] = 0x00;
            // PE\0\0 signature
            buf[0x40] = 'P'; buf[0x41] = 'E'; buf[0x42] = 0x00; buf[0x43] = 0x00;
            // COFF file header (machine, numsections, ...)
            // Machine = 0x014c (i386)
            buf[0x44] = 0x4c; buf[0x45] = 0x01;
            // NumberOfSections = 1
            buf[0x46] = 0x01; buf[0x47] = 0x00;
            // SizeOfOptionalHeader = 0xE0 (PE32)
            buf[0x54] = 0xe0; buf[0x55] = 0x00;
            // Characteristics = executable image
            buf[0x56] = 0x02; buf[0x57] = 0x01;
            // Optional header magic = 0x010b (PE32) at 0x58
            buf[0x58] = 0x0b; buf[0x59] = 0x01;

            // Splice the whole fuzz payload into the body; the resource directory
            // / version-info structures parsed by the PE plugin and handed to
            // r_str_utf16_to_utf8 are carved by the fuzzer from these bytes.
            memcpy (buf + hdr, data, size);

            RCore *r = r_core_new ();
            if (r) {
                r_core_cmdf (r, "o malloc://%d", (int)total);
                r_io_write_at (r->io, 0, buf, total);
                r_core_cmd0 (r, "oba 0");
                // versioninfo extraction -> bin_pe_versioninfo -> r_str_utf16_to_utf8
                r_core_cmd0 (r, "iV");
                // also force generic info so cp->info / strings run on the PE object
                r_core_cmd0 (r, "i");
                r_core_free (r);
            }
            free (buf);
        }
    }

    return 0;
}