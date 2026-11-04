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

/* Drive dwarf_srcfiles (and the srclines family) over EVERY die in EVERY
   CU, not just the first CU's first sibling as the reference harness does.
   This opens a different route into _dwarf_read_line_table_header /
   operandmismatch: a v4 line table referenced by a DW_AT_stmt_list on a
   nested/child die in a later CU, which the single-CU reference path never
   reaches.  The PoC byte-to-API mapping (whole file -> dwarf_init_b) is
   preserved so the recorded crash still reproduces. */

static void try_srcfiles_on_die(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Error error = 0;
    int res = dwarf_srcfiles(die, &srcfiles, &count, &error);
    if (res == DW_DLV_OK) {
        Dwarf_Signed i = 0;
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    } else if (res == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, error);
        error = 0;
    }

    /* Also exercise the srclines family entry (distinct caller of
       _dwarf_read_line_table_header / operandmismatch). */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        int sres = dwarf_srclines_b(die, &version, &table_count,
            &context, &error);
        if (sres == DW_DLV_OK) {
            Dwarf_Line *linebuf = 0;
            Dwarf_Signed lcount = 0;
            int fres = dwarf_srclines_from_linecontext(context,
                &linebuf, &lcount, &error);
            if (fres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
            dwarf_srclines_dealloc_b(context);
        } else if (sres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    }
}

/* Recursively walk a die, its children and siblings; call srcfiles on each.
   Bounded depth to keep per-input work small. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die die,
    Dwarf_Bool is_info, int depth)
{
    Dwarf_Die cur = die;
    int siblings = 0;

    if (depth > 12) {
        return;
    }
    while (cur) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        Dwarf_Error error = 0;
        int cres;

        try_srcfiles_on_die(dbg, cur);

        cres = dwarf_child(cur, &child, &error);
        if (cres == DW_DLV_OK) {
            walk_dies(dbg, child, is_info, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (cres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }

        cres = dwarf_siblingof_b(dbg, cur, is_info, &sib, &error);
        if (cur != die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (cres == DW_DLV_OK) {
            cur = sib;
        } else {
            if (cres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
            cur = 0;
        }
        if (++siblings > 4096) {
            if (cur && cur != die) {
                dwarf_dealloc(dbg, cur, DW_DLA_DIE);
            }
            break;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp = 0;
    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;

    sprintf(filename, "/tmp/libfuzzer_v4.%d", getpid());

    /* Same byte-to-API mapping as the reference harness: the whole input
       is written verbatim and handed to dwarf_init_b. */
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, 1, size, fp);
    }
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, &error);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && dbg) {
            dwarf_dealloc_error(dbg, error);
        }
        if (dbg) {
            dwarf_finish(dbg);
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate over ALL compilation units (both .debug_info and
       .debug_types), and for each walk the full die tree, driving
       dwarf_srcfiles / dwarf_srclines_b on every die.  This reaches the
       v4 .debug_line line-table parse (operandmismatch) for stmt_list
       attributes on dies the reference harness never visits. */
    {
        int sect;
        for (sect = 0; sect < 2; ++sect) {
            Dwarf_Bool is_info = (sect == 0) ? 1 : 0;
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
                    &type_signature, &typeoffset, &next_cu_header_offset,
                    &header_cu_type, &error);
                if (cres == DW_DLV_NO_ENTRY) {
                    break;
                }
                if (cres == DW_DLV_ERROR) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                    break;
                }

                cres = dwarf_siblingof_b(dbg, NULL, is_info,
                    &cu_die, &error);
                if (cres == DW_DLV_OK) {
                    walk_dies(dbg, cu_die, is_info, 0);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (cres == DW_DLV_ERROR) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }

                if (++cu_guard > 4096) {
                    break;
                }
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}