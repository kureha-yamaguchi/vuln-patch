#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "dwarf.h"
#include "libdwarf.h"

/* Anchor: same as reference harness srcfiles path. */
static int do_srcfiles(Dwarf_Debug dbg, Dwarf_Die somedie, Dwarf_Error *error) {
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = 0;

    res = dwarf_srcfiles(somedie, &srcfiles, &count, error);
    if (res != DW_DLV_OK) {
        return res;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    return DW_DLV_OK;
}

/*
 * NEW ROUTE: the old .debug_macinfo public API dwarf_get_macro_details().
 * This is a public entry point that no accepted harness calls. It parses
 * the .debug_macinfo section for the CU and, in the macinfo printing/consuming
 * path, re-enters line-table header parsing for the CU die (print_macinfo_by_offset
 * calls dwarf_srcfiles). We carve the macro offset from the fuzz bytes and give
 * libFuzzer the whole range so it can position line_ptr arbitrarily, exercising
 * the same unbounded opcode_base assumption in _dwarf_read_line_table_header /
 * operandmismatch along a different caller chain (H6/H7).
 */
static void do_macro_details(Dwarf_Debug dbg, Dwarf_Die cu_die,
    const uint8_t *data, size_t size, Dwarf_Error *errp)
{
    Dwarf_Unsigned macro_offset = 0;
    Dwarf_Unsigned max_count = 0;
    Dwarf_Signed entry_count = 0;
    Dwarf_Macro_Details *details = 0;
    int res = 0;

    /* Carve a macro offset from the first bytes of the payload. Do not clamp
       it to a 'safe' value; the library must validate it itself. */
    if (size >= 8) {
        macro_offset =
            ((Dwarf_Unsigned)data[0]) |
            ((Dwarf_Unsigned)data[1] << 8) |
            ((Dwarf_Unsigned)data[2] << 16) |
            ((Dwarf_Unsigned)data[3] << 24) |
            ((Dwarf_Unsigned)data[4] << 32) |
            ((Dwarf_Unsigned)data[5] << 40) |
            ((Dwarf_Unsigned)data[6] << 48) |
            ((Dwarf_Unsigned)data[7] << 56);
    }
    if (size >= 10) {
        max_count = ((Dwarf_Unsigned)data[8]) |
            ((Dwarf_Unsigned)data[9] << 8);
    }

    res = dwarf_get_macro_details(dbg, macro_offset, max_count,
        &entry_count, &details, errp);
    if (res == DW_DLV_OK && details) {
        dwarf_dealloc(dbg, details, DW_DLA_STRING);
    } else if (res == DW_DLV_ERROR && errp && *errp) {
        dwarf_dealloc_error(dbg, *errp);
        *errp = 0;
    }
    (void)cu_die;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    /* Keep the reference harness's byte-to-API mapping exactly: whole buffer
       written to a file, no prefix consumed, no re-encoding. */
    fwrite(data, size, 1, fp);
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd != -1) {
        res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
            &dbg, errp);
        if (res == DW_DLV_OK) {
            Dwarf_Bool is_info = 0;
            Dwarf_Unsigned cu_header_length = 0;
            Dwarf_Half version_stamp = 0;
            Dwarf_Off abbrev_offset = 0;
            Dwarf_Half address_size = 0;
            Dwarf_Half length_size = 0;
            Dwarf_Half extension_size = 0;
            Dwarf_Sig8 type_signature;
            Dwarf_Unsigned typeoffset = 0;
            Dwarf_Unsigned next_cu_header_offset = 0;
            Dwarf_Half header_cu_type = 0;
            Dwarf_Die cu_die = 0;
            static const Dwarf_Sig8 zerosignature;
            int cres = 0;

            type_signature = zerosignature;

            cres = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
                &version_stamp, &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (cres == DW_DLV_OK) {
                int sres = dwarf_siblingof_b(dbg, NULL, is_info,
                    &cu_die, errp);
                if (sres == DW_DLV_OK) {
                    /* NEW ROUTE first: drive the same input bytes through the
                       macinfo public API, which re-enters CU/line parsing. */
                    do_macro_details(dbg, cu_die, data, size, errp);

                    /* ANCHOR: original crash site reached through the same
                       dwarf_srcfiles path the PoC was shaped for. */
                    do_srcfiles(dbg, cu_die, errp);

                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (sres == DW_DLV_ERROR && errp && *errp) {
                    dwarf_dealloc_error(dbg, *errp);
                    *errp = 0;
                }
            } else if (cres == DW_DLV_ERROR && errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
        } else if (res == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }

    dwarf_finish(dbg);
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}