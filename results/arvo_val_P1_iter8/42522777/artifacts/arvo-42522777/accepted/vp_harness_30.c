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

/* Drive dwarf_srcfiles (anchor -> _dwarf_read_line_table_header ->
   operandmismatch) through a NEW route: recurse over child DIEs and
   iterate every CU, so the untrusted standard_opcode_count /
   opcode_base region is exercised from many distinct callers rather
   than only the first CU's top DIE. Byte-to-API mapping is identical
   to the reference harness: raw (data,size) -> temp file -> dwarf_init_b. */

static void try_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    int res = dwarf_srcfiles(die, &srcfiles, &count, errp);
    if (res == DW_DLV_OK) {
        Dwarf_Signed i = 0;
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    } else if (res == DW_DLV_ERROR && errp && *errp) {
        dwarf_dealloc_error(dbg, *errp);
        *errp = 0;
    }
}

/* Recurse the DIE tree (bounded depth), calling dwarf_srcfiles on each
   DIE. Each DIE may carry a DW_AT_stmt_list pointing at the .debug_line
   prologue, so this feeds the same truncated/overlong line-table header
   into the header reader from multiple callers. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Bool is_info,
    int depth, Dwarf_Error *errp)
{
    Dwarf_Die cur = die;
    int siblings = 0;

    if (depth > 24) {
        return;
    }
    while (cur) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int cres;

        try_srcfiles(dbg, cur, errp);

        cres = dwarf_child(cur, &child, errp);
        if (cres == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1, errp);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (cres == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }

        cres = dwarf_siblingof_b(dbg, cur, is_info, &sib, errp);
        if (cur != die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (cres != DW_DLV_OK) {
            if (cres == DW_DLV_ERROR && errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
            cur = 0;
            break;
        }
        cur = sib;
        if (++siblings > 4096) {
            if (cur) {
                dwarf_dealloc(dbg, cur, DW_DLA_DIE);
            }
            break;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;

    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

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

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && dbg && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        if (dbg) {
            dwarf_finish(dbg);
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate over BOTH is_info and is_types section CUs, and over EVERY
       CU in each, recursing into child DIEs. This is the new route:
       dwarf_srcfiles is reached from many DIEs/CUs, not just the first
       top-level DIE, so the untrusted line-table-header fields drive
       _dwarf_read_line_table_header / operandmismatch from distinct
       callers. The raw PoC bytes still reach the API unmodified. */
    {
        Dwarf_Bool info_modes[2];
        int m;
        info_modes[0] = 1; /* .debug_info */
        info_modes[1] = 0; /* .debug_types */

        for (m = 0; m < 2; ++m) {
            Dwarf_Bool is_info = info_modes[m];
            int cu_guard = 0;

            for (;;) {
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
                int cres;

                memset(&type_signature, 0, sizeof(type_signature));

                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, errp);
                if (cres == DW_DLV_ERROR) {
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                    break;
                }
                if (cres == DW_DLV_NO_ENTRY) {
                    break;
                }

                cres = dwarf_siblingof_b(dbg, NULL, is_info,
                    &cu_die, errp);
                if (cres == DW_DLV_OK && cu_die) {
                    walk_dies(dbg, cu_die, is_info, 0, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (cres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }

                if (++cu_guard > 4096) {
                    break;
                }
            }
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