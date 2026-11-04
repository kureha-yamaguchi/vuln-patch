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

/* H5 route: reach operandmismatch via dwarf_srcfiles on a CU DIE
   obtained through dwarf_offdie_b (a public entry point NOT used by
   any accepted harness) and through dwarf_child descent, iterating
   over every CU rather than only the first.  Preserves the reference
   harness's byte-to-API mapping (whole file -> temp file -> dwarf_init_b)
   so the recorded PoC remains a valid seed. */

static void try_srcfiles(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Error error = 0;
    int res;
    Dwarf_Signed i;

    if (!die) {
        return;
    }
    res = dwarf_srcfiles(die, &srcfiles, &count, &error);
    if (res == DW_DLV_OK) {
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    } else if (res == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, error);
        error = 0;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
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

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate every CU in .debug_info (is_info = 1).  For each CU we
       reach its root DIE through TWO distinct public routes:
         (a) dwarf_offdie_b on the CU-relative DIE offset recovered from
             dwarf_siblingof_b via dwarf_dieoffset, and
         (b) dwarf_child descent.
       dwarf_offdie_b is not used by any accepted harness, so this opens a
       new route into dwarf_srcfiles -> _dwarf_read_line_table_header ->
       operandmismatch (H5: long opcode-length array / check_count >=
       table_length). */
    {
        Dwarf_Bool is_info = 1;
        Dwarf_Error error = 0;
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
            int nres;

            memset(&type_signature, 0, sizeof(type_signature));

            nres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, &error);
            if (nres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
                break;
            }
            if (nres != DW_DLV_OK) {
                break;
            }

            nres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
            if (nres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
                cu_die = 0;
            }

            if (cu_die) {
                Dwarf_Off die_global_off = 0;
                Dwarf_Error offerr = 0;
                int ores;

                /* Route (a): recover this DIE's global offset and
                   re-fetch it through dwarf_offdie_b, a distinct public
                   entry that no accepted harness exercises. */
                ores = dwarf_dieoffset(cu_die, &die_global_off, &offerr);
                if (ores == DW_DLV_ERROR) {
                    dwarf_dealloc_error(dbg, offerr);
                    offerr = 0;
                } else if (ores == DW_DLV_OK) {
                    Dwarf_Die off_die = 0;
                    int odres = dwarf_offdie_b(dbg, die_global_off,
                        is_info, &off_die, &offerr);
                    if (odres == DW_DLV_OK && off_die) {
                        try_srcfiles(dbg, off_die);
                        dwarf_dealloc(dbg, off_die, DW_DLA_DIE);
                    } else if (odres == DW_DLV_ERROR) {
                        dwarf_dealloc_error(dbg, offerr);
                        offerr = 0;
                    }
                }

                /* Route (b): the direct CU DIE (anchors the known path
                   so the recorded PoC still drives the trigger). */
                try_srcfiles(dbg, cu_die);

                /* Route (c): first child DIE, another DIE handle that may
                   also carry DW_AT_stmt_list and re-enter the header
                   parser. */
                {
                    Dwarf_Die child = 0;
                    Dwarf_Error cerr = 0;
                    int cres = dwarf_child(cu_die, &child, &cerr);
                    if (cres == DW_DLV_OK && child) {
                        try_srcfiles(dbg, child);
                        dwarf_dealloc(dbg, child, DW_DLA_DIE);
                    } else if (cres == DW_DLV_ERROR) {
                        dwarf_dealloc_error(dbg, cerr);
                        cerr = 0;
                    }
                }

                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                cu_die = 0;
            }

            if (++cu_guard > 64) {
                /* bound work so the fuzzer stays fast */
                break;
            }
        }
    }

    /* Also try the .debug_types section (is_info = 0) as a further
       distinct iteration, which reaches dwarf_srcfiles for type units. */
    {
        Dwarf_Bool is_info = 0;
        Dwarf_Error error = 0;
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
            int nres;

            memset(&type_signature, 0, sizeof(type_signature));

            nres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, &error);
            if (nres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
                break;
            }
            if (nres != DW_DLV_OK) {
                break;
            }

            nres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
            if (nres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
                cu_die = 0;
            }
            if (cu_die) {
                try_srcfiles(dbg, cu_die);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                cu_die = 0;
            }
            if (++cu_guard > 64) {
                break;
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}