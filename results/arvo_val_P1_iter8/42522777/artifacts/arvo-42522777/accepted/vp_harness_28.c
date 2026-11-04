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
 * H1 route variant: reach operandmismatch via _dwarf_internal_srclines
 * by driving dwarf_srcfiles / dwarf_srclines_b over EVERY DIE in the
 * CU tree (recursive child + sibling walk), not just the top CU DIE.
 * Accepted harnesses only touch the first CU DIE; walking deeper DIEs
 * drives the header reader with each DIE's own DW_AT_stmt_list offset,
 * a distinct call path into _dwarf_read_line_table_header -> operandmismatch.
 *
 * Only functions confirmed to link in this build are used.
 */

static void drive_die_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    /* Primary anchor: same byte->API mapping as reference harness. */
    {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        int res = dwarf_srcfiles(die, &srcfiles, &count, errp);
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
    }

    /* Secondary: new-interface srclines over the same DIE, then exercise
       dwarf_srclines_files_indexes (distinct public entry into the
       file-name / count handling that shares the header-read region). */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        int sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
        if (sres == DW_DLV_OK && context) {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            int ires = dwarf_srclines_files_indexes(context, &baseindex,
                &file_count, &endindex, errp);
            if (ires == DW_DLV_ERROR && errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
            dwarf_srclines_dealloc_b(context);
        } else if (sres == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }
}

/* Recursive DIE-tree walk: open a route the accepted harnesses do not
   walk (they only call on the top CU DIE). */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die in_die,
    Dwarf_Bool is_info, int depth, Dwarf_Error *errp)
{
    Dwarf_Die cur = in_die;

    if (depth > 24) {
        return;
    }
    for (;;) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int cres;

        drive_die_srcfiles(dbg, cur, errp);

        /* descend */
        cres = dwarf_child(cur, &child, errp);
        if (cres == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1, errp);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (cres == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }

        /* advance to sibling */
        cres = dwarf_siblingof_b(dbg, cur, is_info, &sib, errp);
        if (cur != in_die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (cres == DW_DLV_OK && sib) {
            cur = sib;
            continue;
        }
        if (cres == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
        break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    int fuzz_fd;
    int res;
    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;

    if (size == 0) {
        return 0;
    }

    /* Same byte->API mapping as the reference harness: whole (data,size)
       written verbatim as the ELF object; no prefix consumed, no re-encode. */
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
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

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && dbg == 0 && error) {
            /* no dbg to attach to; leak-safe path */
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate over multiple CUs in both .debug_info and .debug_types,
       walking the full DIE tree of each: a broader route than the
       single-CU, single-DIE accepted harnesses. */
    {
        int pass;
        for (pass = 0; pass < 2; ++pass) {
            Dwarf_Bool is_info = (pass == 0) ? 1 : 0;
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
                int cres;

                memset(&type_signature, 0, sizeof(type_signature));

                res = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset, &next_cu_header_offset,
                    &header_cu_type, errp);
                if (res == DW_DLV_ERROR) {
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                    break;
                }
                if (res != DW_DLV_OK) {
                    break; /* DW_DLV_NO_ENTRY: all CUs consumed */
                }

                cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (cres == DW_DLV_OK && cu_die) {
                    walk_dies(dbg, cu_die, is_info, 0, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (cres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }

                if (++guard > 4096) {
                    break;
                }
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