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
 * H8: _dwarf_decode_line_udata_form, reached via a DWARF v5 line-table
 * header whose directory/file entry-format table uses DW_FORM_udata.
 *
 * Anchor: keep the reference harness's byte-to-API mapping exactly
 *   (bytes -> temp file -> dwarf_init_b -> cu header -> sibling die ->
 *    dwarf_srcfiles), so the recorded PoC still reaches operandmismatch.
 *
 * New route: before the anchored dwarf_srcfiles call, drive each DIE
 *   through dwarf_srclines_b / dwarf_srclines_two_level_from_linecontext,
 *   which reach _dwarf_read_line_table_header via _dwarf_internal_srclines
 *   (a DISTINCT caller from dwarf_srcfiles). Also iterate every CU and
 *   every DIE child, not just the first sibling, so mutations of the PoC
 *   into a v5 entry-format table can be parsed through the udata decoder.
 */

/* Drive one DIE through the line-table readers along several paths. */
static void exercise_die(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error err = 0;
    int res = 0;

    /* Route A: _dwarf_internal_srclines via dwarf_srclines_b.
       This reaches _dwarf_read_line_table_header (and thus the v5
       entry-format / udata-form decoding and operandmismatch) through
       a caller other than dwarf_srcfiles. */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        Dwarf_Error e2 = 0;

        res = dwarf_srclines_b(die, &version, &table_count, &context, &e2);
        if (res == DW_DLV_OK && context) {
            Dwarf_Line *linebuf = 0;
            Dwarf_Signed linecount = 0;
            Dwarf_Line *linebuf_actuals = 0;
            Dwarf_Signed linecount_actuals = 0;
            Dwarf_Small tc2 = 0;
            Dwarf_Error e3 = 0;

            /* two-level path drives more of the v5 table parsing */
            dwarf_srclines_two_level_from_linecontext(
                context, &linebuf, &linecount,
                &linebuf_actuals, &linecount_actuals, &e3);
            if (e3) {
                dwarf_dealloc_error(dbg, e3);
                e3 = 0;
            }

            {
                Dwarf_Error e4 = 0;
                Dwarf_Line *lb2 = 0;
                Dwarf_Signed lc2 = 0;
                dwarf_srclines_from_linecontext(context, &lb2, &lc2, &e4);
                if (e4) {
                    dwarf_dealloc_error(dbg, e4);
                    e4 = 0;
                }
            }

            {
                Dwarf_Signed baseindex = 0;
                Dwarf_Signed file_count = 0;
                Dwarf_Signed endindex = 0;
                Dwarf_Error e5 = 0;
                dwarf_srclines_files_indexes(context, &baseindex,
                    &file_count, &endindex, &e5);
                if (e5) {
                    dwarf_dealloc_error(dbg, e5);
                    e5 = 0;
                }
            }
            (void)tc2;
            dwarf_srclines_dealloc_b(context);
        } else if (res == DW_DLV_ERROR && e2) {
            dwarf_dealloc_error(dbg, e2);
            e2 = 0;
        }
    }

    /* Route B: the header-check / printing paths, which also funnel
       through _dwarf_read_line_table_header. */
    {
        int lineheader_errcount = 0;
        Dwarf_Error e6 = 0;
        dwarf_check_lineheader_b(die, &lineheader_errcount, &e6);
        if (e6) {
            dwarf_dealloc_error(dbg, e6);
            e6 = 0;
        }
    }
    {
        int lineheader_errcount = 0;
        Dwarf_Error e7 = 0;
        dwarf_print_lines(die, &e7, &lineheader_errcount);
        if (e7) {
            dwarf_dealloc_error(dbg, e7);
            e7 = 0;
        }
    }

    /* ANCHOR: the recorded-PoC path, unchanged byte-to-API mapping. */
    {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        Dwarf_Signed i = 0;
        Dwarf_Error e8 = 0;

        res = dwarf_srcfiles(die, &srcfiles, &count, &e8);
        if (res == DW_DLV_OK) {
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        } else if (res == DW_DLV_ERROR && e8) {
            dwarf_dealloc_error(dbg, e8);
            e8 = 0;
        }
    }
    (void)err;
}

/* Recurse over a DIE and its children/siblings, bounded. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die in_die,
    Dwarf_Bool is_info, int depth)
{
    Dwarf_Die cur = in_die;
    int guard = 0;

    if (depth > 6) {
        return;
    }
    while (cur && guard < 64) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        Dwarf_Error err = 0;
        int res = 0;

        exercise_die(dbg, cur);

        res = dwarf_child(cur, &child, &err);
        if (res == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (res == DW_DLV_ERROR && err) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }

        res = dwarf_siblingof_b(dbg, cur, is_info, &sib, &err);
        if (cur != in_die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (res == DW_DLV_OK && sib) {
            cur = sib;
        } else {
            if (res == DW_DLV_ERROR && err) {
                dwarf_dealloc_error(dbg, err);
                err = 0;
            }
            cur = 0;
        }
        ++guard;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp = 0;
    int fuzz_fd = -1;
    Dwarf_Debug dbg = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    /* Same file-based byte delivery as the reference harness:
       the whole (data,size) becomes the ELF object, unmodified. */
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

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res == DW_DLV_OK) {
        /* Iterate BOTH info sections to broaden reach for mutations
           that build a v5 line table. */
        Dwarf_Bool is_info_vals[2];
        int ivi = 0;

        is_info_vals[0] = 1; /* .debug_info */
        is_info_vals[1] = 0; /* .debug_types (DWARF4-style) */

        for (ivi = 0; ivi < 2; ++ivi) {
            Dwarf_Bool is_info = is_info_vals[ivi];
            int cu_guard = 0;

            while (cu_guard < 64) {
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
                Dwarf_Error cerr = 0;
                static const Dwarf_Sig8 zerosignature;

                type_signature = zerosignature;
                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, &cerr);
                if (cres == DW_DLV_OK) {
                    Dwarf_Die first = 0;
                    Dwarf_Error serr = 0;
                    int sres = dwarf_siblingof_b(dbg, NULL, is_info,
                        &first, &serr);
                    if (sres == DW_DLV_OK && first) {
                        walk_dies(dbg, first, is_info, 0);
                        dwarf_dealloc(dbg, first, DW_DLA_DIE);
                    } else if (sres == DW_DLV_ERROR && serr) {
                        dwarf_dealloc_error(dbg, serr);
                        serr = 0;
                    }
                } else {
                    if (cres == DW_DLV_ERROR && cerr) {
                        dwarf_dealloc_error(dbg, cerr);
                        cerr = 0;
                    }
                    /* DW_DLV_NO_ENTRY or error ends this section. */
                    break;
                }
                ++cu_guard;
            }
        }
    }

    free(errp);
    dwarf_finish(dbg);
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    (void)error;
    return 0;
}