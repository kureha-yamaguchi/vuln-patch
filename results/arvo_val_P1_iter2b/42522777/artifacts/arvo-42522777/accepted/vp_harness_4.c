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
 * Root cause under study:
 *   operandmismatch() in dwarf_line_table_reader_common.h reads
 *   linetable[i] / table[i] for i in [0,check_count), trusting that the
 *   .debug_line buffer (allocated by elf_load_nolibelf_section) is large
 *   enough.  It is reached from _dwarf_read_line_table_header, which has
 *   THREE callers: dwarf_srcfiles, _dwarf_internal_srclines and
 *   _dwarf_internal_printlines.
 *
 * This harness opens a DIFFERENT route into that header reader than the
 * reference harness: it walks every CU, recurses into child DIEs, and
 * drives the line-table header read through dwarf_srclines_b (-> the
 * internal srclines path) and dwarf_srclines_files_indexes (an uncovered
 * public entry point) BEFORE the anchored dwarf_srcfiles call.  Each of
 * those forces _dwarf_read_line_table_header -> operandmismatch on a DIE
 * the reference harness never visits (children, deeper CUs).
 */

static void exercise_srclines(Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres;

    /* Route via _dwarf_internal_srclines -> _dwarf_read_line_table_header
       -> operandmismatch (the standard-opcode-length table comparison). */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
    if (sres == DW_DLV_OK && context) {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;

        /* Uncovered public entry point exercising the files list that the
           header reader populated. */
        dwarf_srclines_files_indexes(context, &baseindex, &file_count,
            &endindex, errp);

        {
            Dwarf_Line *linebuf = 0;
            Dwarf_Signed linecount = 0;
            if (dwarf_srclines_from_linecontext(context, &linebuf,
                    &linecount, errp) == DW_DLV_OK) {
                /* consume, nothing to free per-line here */
            }
        }
        dwarf_srclines_dealloc_b(context);
    }
}

static void exercise_srcfiles(Dwarf_Debug dbg, Dwarf_Die die,
    Dwarf_Error *errp)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;

    /* The anchored call that reproduces the known crash site. */
    if (dwarf_srcfiles(die, &srcfiles, &count, errp) == DW_DLV_OK) {
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    }
}

/* Recurse through the DIE tree so that the line-table header reader is
   driven on child DIEs too, not just the top CU die. Bounded depth. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Bool is_info,
    int depth, Dwarf_Error *errp)
{
    Dwarf_Die cur = die;
    int siblings = 0;

    if (depth > 12) {
        return;
    }

    while (cur) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int cres;

        /* Drive both sibling entry routes into the header reader on this
           DIE before the anchored srcfiles call, so on a fixed build the
           whole tree is explored. */
        exercise_srclines(cur, errp);
        exercise_srcfiles(dbg, cur, errp);

        cres = dwarf_child(cur, &child, errp);
        if (cres == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1, errp);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        }

        if (dwarf_siblingof_b(dbg, cur, is_info, &sib, errp) != DW_DLV_OK) {
            sib = 0;
        }
        if (cur != die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        cur = sib;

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
    FILE *fp;
    int fuzz_fd;
    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    int res;

    /* Same bytes-to-API mapping as the reference harness: raw file. */
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", (int)getpid());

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
        Dwarf_Bool is_info = 1;  /* exercise .debug_info first */
        int pass;

        for (pass = 0; pass < 2; ++pass) {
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
                int ncu;

                memset(&type_signature, 0, sizeof(type_signature));

                ncu = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset, &next_cu_header_offset,
                    &header_cu_type, errp);
                if (ncu != DW_DLV_OK) {
                    break;
                }

                if (dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp)
                        == DW_DLV_OK && cu_die) {
                    /* New route: recurse the full DIE tree, driving the
                       line-table header reader (and operandmismatch) on
                       children and deeper CUs. */
                    walk_dies(dbg, cu_die, is_info, 0, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                }

                if (++cu_guard > 4096) {
                    break;
                }
            }
            is_info = 0;  /* second pass over .debug_types style units */
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}