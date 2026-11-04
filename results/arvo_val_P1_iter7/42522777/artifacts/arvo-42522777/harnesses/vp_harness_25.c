#include "dwarf.h"
#include "libdwarf.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/*
 * H2 route: drive the recorded line-table bytes through
 * _dwarf_internal_printlines (via the public dwarf_print_lines entry)
 * as well as dwarf_check_lineheader_b, which are different callers of
 * _dwarf_read_line_table_header than dwarf_srcfiles.  These reach
 * operandmismatch through a distinct caller with its own section_length
 * and bogus_bytes arguments, so a bound added only on the srcfiles path
 * would not cover them.
 *
 * We KEEP the reference harness byte-to-API mapping for the PoC:
 * write (data,size) verbatim to a temp file, init with dwarf_init_b,
 * fetch the first CU and its DIE, then diverge by driving the line
 * header parse through the print/check entry points FIRST.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, size, 1, fp);
    }
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res != DW_DLV_OK) {
        if (dbg) {
            dwarf_finish(dbg);
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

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
    int cres;

    type_signature = zerosignature;

    cres = dwarf_next_cu_header_d(
        dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
        &address_size, &length_size, &extension_size, &type_signature,
        &typeoffset, &next_cu_header_offset, &header_cu_type, errp);

    if (cres == DW_DLV_OK) {
        cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (cres == DW_DLV_OK && cu_die) {
            /*
             * NEW ROUTE (H2): dwarf_print_lines reaches
             * _dwarf_internal_printlines, a different caller of
             * _dwarf_read_line_table_header / operandmismatch than
             * dwarf_srcfiles.  Drive the fuzzed line-table bytes through
             * it FIRST so that on a fixed build the whole harness runs
             * and the fuzzer continues to explore this path.
             *
             * dwarf_print_lines prints via the library's registered
             * printf callback.  We do NOT register our own callback
             * (passing a bare function pointer where the API expects a
             * Dwarf_Printf_Callback_Info_s* is what caused the earlier
             * SEGV); the default path is safe.
             */
            int print_errcount = 0;
            dwarf_print_lines(cu_die, errp, &print_errcount);

            /* Also exercise the header-check entry (same header reader). */
            int check_errcount = 0;
            dwarf_check_lineheader_b(cu_die, &check_errcount, errp);

            /*
             * Finally the anchored srcfiles route, matching the recorded
             * PoC's original path, so the PoC still reproduces as a seed.
             */
            {
                Dwarf_Signed count = 0;
                char **srcfiles = 0;
                int sres = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
                if (sres == DW_DLV_OK) {
                    Dwarf_Signed i;
                    for (i = 0; i < count; ++i) {
                        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                    }
                    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
                }
            }

            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}