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
 * Harness #1: most direct route into _dwarf_read_line_table_header via
 * dwarf_srclines_b -> _dwarf_internal_srclines, iterating over every CU
 * in the object so the line-table-header parser (the region the fix
 * touched) gets exercised repeatedly, and exercising the two-level and
 * logicals accessors so the double-free / line-table-header error paths
 * are re-entered.  No PoC bytes are hard-coded; the fuzzer mutates the
 * seed and we pass (data,size) through unchanged, exactly like the
 * reference harness.
 */

static void drive_line_tables(Dwarf_Debug dbg, Dwarf_Die die,
    Dwarf_Error *errp)
{
    Dwarf_Signed count = 0;
    Dwarf_Line_Context context = 0;
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed i = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Unsigned version = 0;
    int sres = 0;

    /* The crash frame is reached through dwarf_srclines_b. */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
    if (sres != DW_DLV_OK) {
        if (*errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
        return;
    }

    /* Pull logicals table. */
    sres = dwarf_srclines_from_linecontext(context, &linebuf, &count, errp);
    if (sres == DW_DLV_OK) {
        for (i = 0; i < count; ++i) {
            Dwarf_Line line = linebuf[i];
            Dwarf_Unsigned linenum = 0;
            char *linesrc = 0;
            dwarf_lineno(line, &linenum, errp);
            dwarf_line_srcfileno(line, &linenum, errp);
            dwarf_linesrc(line, &linesrc, errp);
            if (linesrc) {
                dwarf_dealloc(dbg, linesrc, DW_DLA_STRING);
            }
        }
    } else if (*errp) {
        dwarf_dealloc_error(dbg, *errp);
        *errp = 0;
    }

    /* Two-level accessor re-enters the header-read machinery. */
    {
        Dwarf_Line *actuals = 0;
        Dwarf_Signed actcount = 0;
        Dwarf_Line *logicals = 0;
        Dwarf_Signed logcount = 0;
        sres = dwarf_srclines_two_level_from_linecontext(context,
            &logicals, &logcount, &actuals, &actcount, errp);
        if (sres != DW_DLV_OK && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }

    dwarf_srclines_dealloc_b(context);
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
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        if (dbg) {
            dwarf_finish(dbg);
        }
        if (error) {
            /* error object may be the special no-dbg one; safe to drop */
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Walk every CU so we hit many distinct line-table headers. */
    {
        Dwarf_Bool is_info = 1;
        int guard = 0;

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

            if (++guard > 4096) {
                break;
            }

            nres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, errp);
            if (nres == DW_DLV_NO_ENTRY) {
                /* switch to .debug_types once if we were in .debug_info */
                if (is_info) {
                    is_info = 0;
                    continue;
                }
                break;
            }
            if (nres != DW_DLV_OK) {
                if (error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                break;
            }

            nres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (nres == DW_DLV_OK && cu_die) {
                drive_line_tables(dbg, cu_die, errp);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            } else if (nres != DW_DLV_OK && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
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