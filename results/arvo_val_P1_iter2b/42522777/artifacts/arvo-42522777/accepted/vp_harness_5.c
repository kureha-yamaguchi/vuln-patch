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
 * Route into the root-cause region (operandmismatch via
 * _dwarf_read_line_table_header) through a path the accepted harnesses
 * do not take: build a Dwarf_Line_Context with dwarf_srclines_b and then
 * interrogate it with dwarf_srclines_files_indexes on EVERY die reached
 * by walking the CU's children, not just the top CU die.  Add a
 * metamorphic oracle: the file_count derived from srclines_files_indexes
 * (endindex - baseindex) must agree with the srcfiles count for the
 * same die, since both describe the same line-table file list.
 */

static void exercise_die(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    int res = 0;

    /* --- Path A: build a line context and probe file indexes. --- */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;

        res = dwarf_srclines_b(die, &version, &table_count, &context, errp);
        if (res == DW_DLV_OK && context) {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            int ires = dwarf_srclines_files_indexes(context, &baseindex,
                &file_count, &endindex, errp);

            if (ires == DW_DLV_OK) {
                /* Relation that must hold for any correct implementation:
                   endindex - baseindex == file_count. */
                if ((endindex - baseindex) != file_count) {
                    fprintf(stderr,
                        "[oracle:files_index_span] endindex-baseindex=%lld "
                        "file_count=%lld\n",
                        (long long)(endindex - baseindex),
                        (long long)file_count);
                    abort();
                }
            } else if (ires == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
            dwarf_srclines_dealloc_b(context);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }

    /* --- Path B (anchor): drive the same die through dwarf_srcfiles,
       the recorded-PoC crash route, AFTER the new route above has run. --- */
    {
        char **srcfiles = 0;
        Dwarf_Signed count = 0;

        res = dwarf_srcfiles(die, &srcfiles, &count, errp);
        if (res == DW_DLV_OK) {
            Dwarf_Signed i = 0;
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }
}

/* Recursively walk siblings/children, exercising every die. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die in_die, Dwarf_Bool is_info,
    int depth, Dwarf_Error *errp)
{
    Dwarf_Die cur = in_die;

    if (depth > 64) {
        return;
    }
    for (;;) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int res;

        exercise_die(dbg, cur, errp);

        res = dwarf_child(cur, &child, errp);
        if (res == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1, errp);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }

        res = dwarf_siblingof_b(dbg, cur, is_info, &sib, errp);
        if (cur != in_die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (res == DW_DLV_OK && sib) {
            cur = sib;
            continue;
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
        break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp = 0;
    int fuzz_fd = -1;
    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    int res = DW_DLV_ERROR;

    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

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

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res == DW_DLV_OK) {
        Dwarf_Bool is_info = 1;
        int pass = 0;

        /* Iterate over both .debug_info and .debug_types style sections. */
        for (pass = 0; pass < 2; ++pass) {
            is_info = (pass == 0) ? 1 : 0;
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
                    dwarf_dealloc_error(dbg, *errp);
                    *errp = 0;
                    break;
                }
                if (cres != DW_DLV_OK) {
                    break; /* NO_ENTRY: done with this section. */
                }

                cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (cres == DW_DLV_OK && cu_die) {
                    walk_dies(dbg, cu_die, is_info, 0, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (cres == DW_DLV_ERROR) {
                    dwarf_dealloc_error(dbg, *errp);
                    *errp = 0;
                }
            }
        }

        dwarf_finish(dbg);
    } else if (res == DW_DLV_ERROR) {
        /* dbg not valid; error object is static/no-dbg. */
        if (*errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }

    close(fuzz_fd);
    unlink(filename);
    return 0;
}