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

/*
 * Harness H7: _dwarf_decode_line_string_form
 *
 * Route: drive a DWARF v5 line table (with directory/file entry-format
 * tables using string forms) through the public srcfiles / srclines APIs,
 * reaching _dwarf_read_line_table_header -> _dwarf_decode_line_string_form
 * and the operandmismatch comparison loop.
 *
 * We feed the raw fuzz bytes to dwarf_init_b exactly as the reference
 * harness does (write to a temp file, open, init), so the recorded PoC
 * remains a valid seed.  We then diverge by also exercising
 * dwarf_srclines_b / dwarf_srclines_from_linecontext and the per-file
 * index APIs (dwarf_srclines_files_indexes / dwarf_srclines_files_data_b),
 * which pull on the v5 file-entry string decoding path.
 */

static int walk_die_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp);

static void exercise_srclines(Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context ctx = 0;
    int sres;

    sres = dwarf_srclines_b(die, &version, &table_count, &ctx, errp);
    if (sres != DW_DLV_OK) {
        if (sres == DW_DLV_ERROR && errp && *errp) {
            /* leave error for caller cleanup; just clear here */
        }
        return;
    }

    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        int lres = dwarf_srclines_from_linecontext(ctx, &linebuf,
            &linecount, errp);
        (void)lres;
    }

    /* Drive the v5 file-entry string-decode outputs. */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        int fres = dwarf_srclines_files_indexes(ctx, &baseindex,
            &file_count, &endindex, errp);
        if (fres == DW_DLV_OK) {
            Dwarf_Signed idx;
            for (idx = baseindex; idx < endindex; ++idx) {
                Dwarf_Unsigned dirindex = 0;
                Dwarf_Unsigned modtime = 0;
                Dwarf_Unsigned flength = 0;
                Dwarf_Form_Data16 *md5ptr = 0;
                const char *name = 0;
                int dres = dwarf_srclines_files_data_b(ctx, idx,
                    &name, &dirindex, &modtime, &flength,
                    &md5ptr, errp);
                if (dres != DW_DLV_OK) {
                    break;
                }
                (void)name;
            }
        }
    }

    dwarf_srclines_dealloc_b(ctx);
}

static int walk_die_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    int res;

    /* The anchored call: reproduces the PoC path when input matches. */
    res = dwarf_srcfiles(die, &srcfiles, &count, errp);
    if (res == DW_DLV_OK) {
        Dwarf_Signed i;
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    } else if (res == DW_DLV_ERROR && errp && *errp) {
        dwarf_dealloc_error(dbg, *errp);
        *errp = 0;
    }

    /* New route: v5 line-string / file-entry decoding through srclines. */
    exercise_srclines(die, errp);
    if (errp && *errp) {
        dwarf_dealloc_error(dbg, *errp);
        *errp = 0;
    }

    return DW_DLV_OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    int fuzz_fd;
    int res;
    Dwarf_Debug dbg = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;

    if (size == 0) {
        return 0;
    }

    /* Same bytes-to-API mapping as the reference harness. */
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", (int)getpid());

    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, 1, size, fp);
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            /* dbg not valid; cannot dwarf_dealloc_error safely */
            error = 0;
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate all CUs (both .debug_info and .debug_types if present). */
    {
        Dwarf_Bool is_info = 1;
        int pass;
        for (pass = 0; pass < 2; ++pass) {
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
                    &header_cu_type, errp);
                if (cres == DW_DLV_ERROR) {
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                    break;
                }
                if (cres != DW_DLV_OK) {
                    /* NO_ENTRY: end of this section's CUs. */
                    break;
                }

                cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (cres == DW_DLV_OK && cu_die) {
                    walk_die_srcfiles(dbg, cu_die, errp);

                    /* Walk immediate children too, to reach more DIEs
                       whose DW_AT_stmt_list drive the v5 line header. */
                    {
                        Dwarf_Die child = 0;
                        int chres = dwarf_child(cu_die, &child, errp);
                        while (chres == DW_DLV_OK && child) {
                            Dwarf_Die next = 0;
                            walk_die_srcfiles(dbg, child, errp);
                            chres = dwarf_siblingof_b(dbg, child, is_info,
                                &next, errp);
                            dwarf_dealloc(dbg, child, DW_DLA_DIE);
                            child = next;
                        }
                        if (chres == DW_DLV_ERROR && error) {
                            dwarf_dealloc_error(dbg, error);
                            error = 0;
                        }
                    }

                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (cres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
            }
            is_info = 0; /* second pass: .debug_types */
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}