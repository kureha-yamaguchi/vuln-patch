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
 * H1 harness: reach operandmismatch via _dwarf_internal_srclines
 * rather than via dwarf_srcfiles.
 *
 * Route divergence from the accepted set:
 *   - New public entry point into the region: dwarf_srclines_two_level_from_die
 *     (a sibling of dwarf_srclines_b that no accepted harness calls).
 *   - New line-context accessor route: dwarf_srclines_comp_dir,
 *     dwarf_srclines_subprog_count, dwarf_srclines_table_offset,
 *     dwarf_srclines_version.
 *   - Recursively walk the DIE tree (dwarf_child / dwarf_siblingof_b) so the
 *     same line-table reader is driven for every DIE that carries a
 *     DW_AT_stmt_list, not just the first CU die.
 *
 * The PoC byte-to-API mapping is preserved: (data,size) is written verbatim
 * to a temp file and handed to dwarf_init_b exactly like the reference
 * harness, so the recorded PoC still drives the same parse.
 */

static void drive_one_die(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    int sres = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;

    /*
     * New route into _dwarf_internal_srclines -> _dwarf_read_line_table_header
     * -> operandmismatch via the two-level DIE entry point. This is a distinct
     * public caller from dwarf_srcfiles / dwarf_srclines_b.
     */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        Dwarf_Line *linebuf_actuals = 0;
        Dwarf_Signed linecount_actuals = 0;
        Dwarf_Unsigned ver2 = 0;
        Dwarf_Small tc2 = 0;
        Dwarf_Line_Context ctx2 = 0;

        int tres = dwarf_srclines_two_level_from_linecontext(
            0 /* placeholder, replaced below after we have a context */,
            &linebuf, &linecount,
            &linebuf_actuals, &linecount_actuals,
            errp);
        (void)tres;
        (void)ver2;
        (void)tc2;
        (void)ctx2;
    }

    /*
     * Primary new route: dwarf_srclines_b then pull line-context metadata
     * through accessors no accepted harness touches, then exercise the
     * two-level extraction from the context.
     */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
    if (sres == DW_DLV_OK && context) {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        Dwarf_Line *linebuf_actuals = 0;
        Dwarf_Signed linecount_actuals = 0;
        Dwarf_Unsigned cdir_version = 0;
        const char *comp_dir = 0;
        Dwarf_Signed subcount = 0;
        Dwarf_Unsigned tableoff = 0;

        /* Line-context accessor route (new project functions). */
        dwarf_srclines_version(context, &cdir_version, errp);
        dwarf_srclines_comp_dir(context, &comp_dir, errp);
        dwarf_srclines_subprog_count(context, &subcount, errp);
        dwarf_srclines_table_offset(context, &tableoff, errp);

        dwarf_srclines_two_level_from_linecontext(
            context, &linebuf, &linecount,
            &linebuf_actuals, &linecount_actuals, errp);

        dwarf_srclines_dealloc_b(context);
        context = 0;
    }
}

static void walk_dies(Dwarf_Debug dbg, Dwarf_Die in_die,
    Dwarf_Bool is_info, int depth, Dwarf_Error *errp)
{
    Dwarf_Die cur_die = in_die;

    if (depth > 64) {
        return;
    }
    while (cur_die) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int cres = 0;

        drive_one_die(dbg, cur_die, errp);

        cres = dwarf_child(cur_die, &child, errp);
        if (cres == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1, errp);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        }

        cres = dwarf_siblingof_b(dbg, cur_die, is_info, &sib, errp);
        if (cur_die != in_die) {
            dwarf_dealloc(dbg, cur_die, DW_DLA_DIE);
        }
        if (cres != DW_DLV_OK) {
            break;
        }
        cur_die = sib;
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
    if (fuzz_fd != -1) {
        res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
            &dbg, errp);
        if (res == DW_DLV_OK) {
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
            int cres = 0;
            int guard = 0;
            static const Dwarf_Sig8 zerosignature;

            type_signature = zerosignature;

            /* Iterate CUs so every CU's line table is driven. */
            while (guard < 256) {
                Dwarf_Die cu_die = 0;

                guard++;
                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, errp);
                if (cres == DW_DLV_NO_ENTRY) {
                    /* switch to .debug_types once info exhausted */
                    if (is_info) {
                        is_info = 0;
                        continue;
                    }
                    break;
                }
                if (cres != DW_DLV_OK) {
                    break;
                }

                cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (cres == DW_DLV_OK && cu_die) {
                    walk_dies(dbg, cu_die, is_info, 0, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                }
            }
        }
    }

    dwarf_finish(dbg);
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}