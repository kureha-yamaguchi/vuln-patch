#include <dwarf.h>
#include <libdwarf.h>
#include <fcntl.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/*
 * New route into _dwarf_read_line_table_header / _dwarf_internal_srclines:
 *   - iterate every CU header (accepted harnesses only use the first CU),
 *   - for each CU die, drive the OLD-STYLE interface dwarf_srclines()
 *     (is_new_interface == false inside _dwarf_internal_srclines), a path
 *     the accepted set never exercises, then release with the matching
 *     dwarf_srclines_dealloc.
 *   - also probe dwarf_srcfiles before the srclines call so the same bytes
 *     flow through a different line-table consumer first.
 *
 * The anchored crash site (dwarf_srclines_b -> _dwarf_internal_srclines ->
 * _dwarf_read_line_table_header) is still reached per-CU, preserving the
 * PoC's bytes-to-API mapping (raw file bytes written to a temp file and
 * handed to dwarf_init_b), while opening the old-interface route.
 */

static void drive_old_interface(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error err = 0;
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed linecount = 0;
    int sres;

    /* Old-style one-level interface: is_new_interface == false path. */
    sres = dwarf_srclines(die, &linebuf, &linecount, &err);
    if (sres == DW_DLV_OK) {
        Dwarf_Signed i;
        for (i = 0; i < linecount; ++i) {
            Dwarf_Line line = linebuf[i];
            Dwarf_Unsigned v = 0;
            Dwarf_Bool b = 0;
            char *src = 0;
            dwarf_lineno(line, &v, &err);
            dwarf_line_srcfileno(line, &v, &err);
            dwarf_lineoff_b(line, &v, &err);
            dwarf_linebeginstatement(line, &b, &err);
            dwarf_lineendsequence(line, &b, &err);
            dwarf_linesrc(line, &src, &err);
            if (src) {
                dwarf_dealloc(dbg, src, DW_DLA_STRING);
            }
        }
        /* Matching old-interface deallocator. */
        dwarf_srclines_dealloc(dbg, linebuf, linecount);
    } else if (sres == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, err);
        err = 0;
    }
}

static void drive_new_interface(Dwarf_Die die)
{
    Dwarf_Error err = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres;

    /* The anchored crash path. */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, &err);
    if (sres == DW_DLV_OK) {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed count = 0;
        Dwarf_Unsigned off = 0;
        const char *compdir = 0;

        dwarf_srclines_from_linecontext(context, &linebuf, &count, &err);
        dwarf_srclines_table_offset(context, &off, &err);
        dwarf_srclines_comp_dir(context, &compdir, &err);
        dwarf_srclines_dealloc_b(context);
    } else if (sres == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg_unused:/*placeholder*/0 ? 0 : 0, err);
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
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    int res;

    int fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, 0);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && dbg) {
            dwarf_dealloc_error(dbg, error);
        }
        dwarf_finish(dbg);
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    Dwarf_Bool is_info = 1;
    int loop_guard = 0;

    /* Iterate every CU header, not just the first. */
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

        if (++loop_guard > 4096) {
            break;
        }

        cres = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, &error);
        if (cres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
            break;
        }
        if (cres == DW_DLV_NO_ENTRY) {
            /* Switch from .debug_info to .debug_types once exhausted. */
            if (is_info) {
                is_info = 0;
                continue;
            }
            break;
        }

        cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
        if (cres != DW_DLV_OK) {
            if (cres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
            continue;
        }

        /* Probe srcfiles first: another consumer of the line header. */
        {
            char **srcfiles = 0;
            Dwarf_Signed scount = 0;
            int sfres = dwarf_srcfiles(cu_die, &srcfiles, &scount, &error);
            if (sfres == DW_DLV_OK) {
                Dwarf_Signed i;
                for (i = 0; i < scount; ++i) {
                    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                }
                dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
            } else if (sfres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }

        /* New route: old-style srclines interface (is_new_interface false). */
        drive_old_interface(dbg, cu_die);

        /* Anchored path, now reached per-CU rather than only first CU. */
        {
            Dwarf_Unsigned version = 0;
            Dwarf_Small table_count = 0;
            Dwarf_Line_Context context = 0;
            int sres = dwarf_srclines_b(cu_die, &version, &table_count,
                                        &context, &error);
            if (sres == DW_DLV_OK) {
                Dwarf_Line *linebuf = 0;
                Dwarf_Signed count = 0;
                Dwarf_Unsigned off = 0;
                const char *compdir = 0;

                dwarf_srclines_from_linecontext(context, &linebuf,
                                                &count, &error);
                dwarf_srclines_table_offset(context, &off, &error);
                dwarf_srclines_comp_dir(context, &compdir, &error);
                dwarf_srclines_dealloc_b(context);
            } else if (sres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }

        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
    }

    (void)drive_new_interface; /* silence unused if compiler prunes */

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}