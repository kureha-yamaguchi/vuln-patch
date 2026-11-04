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

/* Drive the same line-table-header parse the crash lives in, but reach it
   from every DIE in every CU, and exercise sibling line APIs
   (dwarf_srclines_files_indexes) that the existing harnesses do not. */

static void probe_die(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error error = 0;
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    int res;

    /* ANCHOR: this drives _dwarf_read_line_table_header -> operandmismatch,
       the exact faulting path, but now from an arbitrary DIE in the tree. */
    res = dwarf_srcfiles(die, &srcfiles, &count, &error);
    if (res == DW_DLV_OK) {
        Dwarf_Signed i;
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    } else if (res == DW_DLV_ERROR) {
        dwarf_dealloc(dbg, error, DW_DLA_ERROR);
        error = 0;
    }

    /* NEW ROUTE: build a line context and query the file-index ranges.
       This re-enters the line-table-header reader via dwarf_srclines_b and
       then calls dwarf_srclines_files_indexes, which no accepted harness
       exercises. */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context line_context = 0;
        int sres;

        sres = dwarf_srclines_b(die, &version, &table_count,
            &line_context, &error);
        if (sres == DW_DLV_OK && line_context) {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            Dwarf_Error e2 = 0;

            /* Uncovered function to steer toward. */
            dwarf_srclines_files_indexes(line_context, &baseindex,
                &file_count, &endindex, &e2);
            if (e2) {
                dwarf_dealloc(dbg, e2, DW_DLA_ERROR);
            }

            /* Also force a header-only validation pass over the same bytes. */
            {
                int lineheader_errcount = 0;
                Dwarf_Error e3 = 0;
                dwarf_check_lineheader_b(die, &lineheader_errcount, &e3);
                if (e3) {
                    dwarf_dealloc(dbg, e3, DW_DLA_ERROR);
                }
            }

            dwarf_srclines_dealloc_b(line_context);
        } else if (sres == DW_DLV_ERROR) {
            dwarf_dealloc(dbg, error, DW_DLA_ERROR);
            error = 0;
        }
    }
}

/* Depth-limited recursive walk over DIE children and siblings so the
   line-table reader is reached from many DIE entry points. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Bool is_info,
    int depth)
{
    Dwarf_Error error = 0;
    int res;

    if (!die || depth > 32) {
        return;
    }

    probe_die(dbg, die);

    /* Descend into children. */
    {
        Dwarf_Die child = 0;
        res = dwarf_child(die, &child, &error);
        if (res == DW_DLV_OK && child) {
            Dwarf_Die cur = child;
            int sibcount = 0;
            while (cur && sibcount < 4096) {
                Dwarf_Die next = 0;
                walk_dies(dbg, cur, is_info, depth + 1);
                res = dwarf_siblingof_b(dbg, cur, is_info, &next, &error);
                dwarf_dealloc(dbg, cur, DW_DLA_DIE);
                if (res != DW_DLV_OK) {
                    if (res == DW_DLV_ERROR) {
                        dwarf_dealloc(dbg, error, DW_DLA_ERROR);
                        error = 0;
                    }
                    cur = 0;
                    break;
                }
                cur = next;
                ++sibcount;
            }
            if (cur) {
                dwarf_dealloc(dbg, cur, DW_DLA_DIE);
            }
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc(dbg, error, DW_DLA_ERROR);
            error = 0;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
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

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res == DW_DLV_OK) {
        /* Iterate over BOTH the .debug_info and .debug_types CU streams so
           the line reader is reached from every CU, not just the first. */
        int pass;
        for (pass = 0; pass < 2; ++pass) {
            Dwarf_Bool is_info = (pass == 0) ? 1 : 0;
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
                Dwarf_Error error = 0;
                Dwarf_Die cu_die = 0;
                int cres;

                memset(&type_signature, 0, sizeof(type_signature));

                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, &error);
                if (cres == DW_DLV_ERROR) {
                    dwarf_dealloc(dbg, error, DW_DLA_ERROR);
                    break;
                }
                if (cres != DW_DLV_OK) {
                    /* DW_DLV_NO_ENTRY: end of this CU stream. */
                    break;
                }

                cres = dwarf_siblingof_b(dbg, NULL, is_info,
                    &cu_die, &error);
                if (cres == DW_DLV_OK && cu_die) {
                    walk_dies(dbg, cu_die, is_info, 0);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (cres == DW_DLV_ERROR) {
                    dwarf_dealloc(dbg, error, DW_DLA_ERROR);
                }

                if (++cu_guard > 4096) {
                    break;
                }
            }
        }
    } else if (res == DW_DLV_ERROR) {
        /* dbg not usable; nothing to dealloc through it reliably. */
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}