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

/* Drive the same v5 .debug_line parse that reaches operandmismatch /
   _dwarf_read_line_table_header, but via additional public entry points
   that exercise the file-entry (MD5/DW_FORM_data16) decoding path:
   dwarf_srclines_files_data_b returns per-file md5 pointers that come from
   _dwarf_extract_data16, and we walk every DIE so more line tables are
   parsed.  The anchored dwarf_srcfiles call is kept identical to the
   reference harness so the recorded PoC still triggers. */

static void exercise_file_data(Dwarf_Line_Context context, Dwarf_Error *errp)
{
    Dwarf_Signed baseindex = 0;
    Dwarf_Signed file_count = 0;
    Dwarf_Signed endindex = 0;
    Dwarf_Signed i = 0;
    int r = 0;

    r = dwarf_srclines_files_indexes(context, &baseindex,
        &file_count, &endindex, errp);
    if (r != DW_DLV_OK) {
        return;
    }
    for (i = baseindex; i < endindex; ++i) {
        Dwarf_Unsigned modtime = 0;
        Dwarf_Unsigned flength = 0;
        Dwarf_Form_Data16 *md5ptr = 0;
        const char *name = 0;
        Dwarf_Unsigned dirindex = 0;
        /* This call walks the file-entry records whose md5 (data16)
           column was decoded by _dwarf_extract_data16. */
        dwarf_srclines_files_data_b(context, i, &name, &dirindex,
            &modtime, &flength, &md5ptr, errp);
    }
}

static void drive_srclines(Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres = 0;

    sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
    if (sres != DW_DLV_OK) {
        return;
    }
    /* New route: pull per-file data (md5/data16) out of the context. */
    exercise_file_data(context, errp);
    dwarf_srclines_dealloc_b(context);
}

static void drive_srcfiles_anchor(Dwarf_Debug dbg, Dwarf_Die die,
    Dwarf_Error *errp)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = 0;

    res = dwarf_srcfiles(die, &srcfiles, &count, errp);
    if (res != DW_DLV_OK) {
        return;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
}

/* Recursively walk a DIE tree, driving the v5 file-entry decoding
   on every DIE that owns a DW_AT_stmt_list.  We cap recursion depth
   to keep per-input work bounded. */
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
        Dwarf_Die next = 0;
        int cres = 0;

        /* New route first: srclines + per-file md5/data16 extraction. */
        drive_srclines(cur, errp);

        /* Then the anchored srcfiles call (what the PoC targets). */
        drive_srcfiles_anchor(dbg, cur, errp);

        cres = dwarf_child(cur, &child, errp);
        if (cres == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1, errp);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        }

        cres = dwarf_siblingof_b(dbg, cur, is_info, &next, errp);
        if (cur != die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (cres != DW_DLV_OK || !next) {
            break;
        }
        cur = next;
        if (++siblings > 4096) {
            if (cur != die) {
                dwarf_dealloc(dbg, cur, DW_DLA_DIE);
            }
            break;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd != -1) {
        res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
            &dbg, errp);
        if (res == DW_DLV_OK) {
            /* Iterate over all CUs (both .debug_info and .debug_types),
               reaching more v5 line tables than the reference harness,
               which only looks at the first CU's first sibling. */
            int pass = 0;
            for (pass = 0; pass < 2; ++pass) {
                Dwarf_Bool is_info = (pass == 0) ? 1 : 0;
                int cu_count = 0;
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
                    int cres = 0;

                    memset(&type_signature, 0, sizeof(type_signature));
                    cres = dwarf_next_cu_header_d(dbg, is_info,
                        &cu_header_length, &version_stamp, &abbrev_offset,
                        &address_size, &length_size, &extension_size,
                        &type_signature, &typeoffset,
                        &next_cu_header_offset, &header_cu_type, errp);
                    if (cres == DW_DLV_NO_ENTRY) {
                        break;
                    }
                    if (cres != DW_DLV_OK) {
                        break;
                    }

                    cres = dwarf_siblingof_b(dbg, NULL, is_info,
                        &cu_die, errp);
                    if (cres == DW_DLV_OK && cu_die) {
                        walk_dies(dbg, cu_die, is_info, 0, errp);
                        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                    }

                    if (++cu_count > 4096) {
                        break;
                    }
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