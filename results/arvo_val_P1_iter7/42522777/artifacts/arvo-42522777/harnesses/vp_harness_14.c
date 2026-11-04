/* H7 harness: reach dwarf_srcfiles / _dwarf_read_line_table_header / operandmismatch
   through the .debug_macinfo / macro-details public API route, instead of the
   plain dwarf_srcfiles(cu_die) route the reference harness uses.

   Anchor: same bytes-to-API mapping as fuzz_srcfiles.c (file -> dwarf_init_b).
   Diverge: carve a macro offset from the first fuzz bytes and drive the CU DIE
   through dwarf_get_macro_details() (a public entry point no accepted harness
   reaches into this region via), which re-enters line-table header parsing.
   Only then take the anchored dwarf_srcfiles() call.
*/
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

/* Walk every macinfo detail chunk for a given CU DIE via the public
   dwarf_get_macro_details API. This re-enters the macinfo code which
   (per the root-cause brief) calls dwarf_srcfiles on the CU DIE, which
   drives _dwarf_read_line_table_header -> operandmismatch. */
static void drive_macro_details(Dwarf_Debug dbg, Dwarf_Die cu_die,
    Dwarf_Unsigned start_offset, Dwarf_Error *errp) {
    /* max_count: let the fuzzer influence it, but keep it bounded so a
       single input stays fast. 0 means "all" in this API. */
    Dwarf_Unsigned max_count = 0;
    Dwarf_Signed detail_count = 0;
    Dwarf_Macro_Details *details = 0;
    Dwarf_Unsigned cur_off = start_offset;
    int iterations = 0;
    int res = 0;

    (void)cu_die;

    /* Iterate the macinfo stream starting at the fuzz-controlled offset.
       dwarf_get_macro_details returns the offset to continue from via the
       returned details' dmd_macro field is not used for continuation;
       instead we re-call with the next offset derived from the API. */
    while (iterations < 8) {
        detail_count = 0;
        details = 0;
        res = dwarf_get_macro_details(dbg, cur_off, max_count,
            &detail_count, &details, errp);
        if (res != DW_DLV_OK) {
            if (res == DW_DLV_ERROR && errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
            break;
        }
        if (details && detail_count > 0) {
            /* Use the last detail's offset to advance; this drives the
               macinfo parser forward and, where DW_MACINFO entries name
               source files, re-enters srcfiles/line-header parsing. */
            Dwarf_Unsigned next = details[detail_count - 1].dmd_offset;
            dwarf_dealloc(dbg, details, DW_DLA_STRING);
            if (next <= cur_off) {
                break;
            }
            cur_off = next;
        } else {
            if (details) {
                dwarf_dealloc(dbg, details, DW_DLA_STRING);
            }
            break;
        }
        ++iterations;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    FILE *fp = 0;

    /* ---- carve a macro offset from the first bytes (fuzzer owns it) ---- */
    Dwarf_Unsigned macro_offset = 0;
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

    /* ---- anchor: same bytes-to-API mapping as the reference harness ---- */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, size, 1, fp);
    }
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            /* dbg not valid; cannot dwarf_dealloc_error against it reliably,
               but libdwarf's init-error is a special static error. */
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    {
        Dwarf_Bool is_info = 1;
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
        int cres = 0;
        int cu_loops = 0;

        memset(&type_signature, 0, sizeof(type_signature));

        /* Walk CUs; for each CU DIE take the macro-details route first,
           then the anchored dwarf_srcfiles route. */
        while (cu_loops < 8) {
            cres = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (cres == DW_DLV_NO_ENTRY) {
                break;
            }
            if (cres == DW_DLV_ERROR) {
                if (error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                break;
            }

            cu_die = 0;
            cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (cres != DW_DLV_OK) {
                if (cres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                ++cu_loops;
                continue;
            }

            /* ---- NEW ROUTE: macinfo / macro-details public API ----
               This re-enters line-table header parsing for the CU via
               dwarf_srcfiles called inside the macinfo code, exercising
               _dwarf_read_line_table_header / operandmismatch through a
               path no accepted harness drives. Done BEFORE the anchored
               srcfiles call so the fixed build still runs this route. */
            drive_macro_details(dbg, cu_die, macro_offset, errp);

            /* ---- anchored route: direct srcfiles on the same CU DIE ---- */
            {
                Dwarf_Signed count = 0;
                char **srcfiles = 0;
                int sres = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
                if (sres == DW_DLV_OK) {
                    Dwarf_Signed i = 0;
                    for (i = 0; i < count; ++i) {
                        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                    }
                    if (srcfiles) {
                        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
                    }
                } else if (sres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
            }

            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            cu_die = 0;
            ++cu_loops;
        }
    }

    if (error) {
        dwarf_dealloc_error(dbg, error);
        error = 0;
    }
    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}