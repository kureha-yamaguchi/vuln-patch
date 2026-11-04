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
 * H1: operandmismatch via _dwarf_internal_srclines.
 *
 * Route distinct from the reference harness anchor (dwarf_srcfiles):
 * we recursively walk every DIE of every CU and drive each one through
 * dwarf_srclines_b -> _dwarf_internal_srclines -> _dwarf_read_line_table_header
 * -> operandmismatch.  The reference harness only ever handed the single
 * top CU DIE to dwarf_srcfiles; here we exercise the srclines_b entry
 * point across the whole DIE tree, so the untrusted standard_opcode_count
 * (check_count) is fed into operandmismatch along a different caller chain.
 *
 * The fuzzer owns the whole ELF container (same bytes-to-API mapping as the
 * reference harness: raw (data,size) written to a file, opened, dwarf_init_b).
 * The controlling fields (standard_opcode_count / opcode table / prologue
 * length / stmt_list offset / .debug_line size) all live inside those bytes
 * and are given to libFuzzer unclamped.
 */

static void drive_srclines(Dwarf_Die die)
{
    Dwarf_Error lerr = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres;

    /* Primary new route into the region: srclines_b path. */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, &lerr);
    if (sres == DW_DLV_OK && context) {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        Dwarf_Error e2 = 0;

        if (dwarf_srclines_from_linecontext(context, &linebuf,
                &linecount, &e2) == DW_DLV_OK) {
            Dwarf_Signed baseindex = 0, file_count = 0, endindex = 0;
            Dwarf_Error e3 = 0;
            dwarf_srclines_files_indexes(context, &baseindex,
                &file_count, &endindex, &e3);
            if (e3) {
                dwarf_dealloc_error(0, e3);
            }
        }
        if (e2) {
            dwarf_dealloc_error(0, e2);
        }
        dwarf_srclines_dealloc_b(context);
        context = 0;
    } else {
        if (lerr) {
            dwarf_dealloc_error(0, lerr);
            lerr = 0;
        }
    }
}

/* Recursively walk siblings and children, driving each DIE. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die in_die,
    Dwarf_Bool is_info, int depth)
{
    Dwarf_Die cur = in_die;

    if (depth > 64) {
        return;
    }
    while (cur) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int rc;
        Dwarf_Error werr = 0;

        drive_srclines(cur);

        rc = dwarf_child(cur, &child, &werr);
        if (rc == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (rc == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, werr);
            werr = 0;
        }

        werr = 0;
        rc = dwarf_siblingof_b(dbg, cur, is_info, &sib, &werr);
        if (cur != in_die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (rc == DW_DLV_OK) {
            cur = sib;
        } else {
            if (rc == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, werr);
            }
            cur = 0;
        }
    }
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
    Dwarf_Error *errp = 0;

    if (size == 0) {
        return 0;
    }

    sprintf(filename, "/tmp/libfuzzer_h1.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res == DW_DLV_OK) {
        Dwarf_Bool is_info = 1;
        int pass;

        /* Iterate CU headers (both .debug_info and .debug_types). */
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
                Dwarf_Error cerr = 0;
                int cres;

                memset(&type_signature, 0, sizeof(type_signature));

                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, &cerr);
                if (cres == DW_DLV_ERROR) {
                    dwarf_dealloc_error(dbg, cerr);
                    break;
                }
                if (cres != DW_DLV_OK) {
                    /* DW_DLV_NO_ENTRY: done with this section. */
                    break;
                }

                cerr = 0;
                cres = dwarf_siblingof_b(dbg, NULL, is_info,
                    &cu_die, &cerr);
                if (cres == DW_DLV_OK && cu_die) {
                    walk_dies(dbg, cu_die, is_info, 0);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (cres == DW_DLV_ERROR) {
                    dwarf_dealloc_error(dbg, cerr);
                }
            }
        }
        dwarf_finish(dbg);
    }

    close(fuzz_fd);
    unlink(filename);
    return 0;
}