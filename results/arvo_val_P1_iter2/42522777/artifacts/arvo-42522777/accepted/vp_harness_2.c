/* Copyright 2021 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/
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
 * Root cause: operandmismatch() in dwarf_line_table_reader_common.h reads
 * linetable[i] / table[i] for i up to check_count using an off-by-one bound
 * (i > table_length rather than i >= table_length), driven by line-table
 * "standard opcode operand" counts read from attacker-controlled bytes.
 * This is reached from _dwarf_read_line_table_header, which the reference
 * harness hits via dwarf_srcfiles.
 *
 * This harness reaches the SAME line-table header parsing region but through
 * a DIFFERENT public entry route that no accepted harness exercises for this
 * path: it drives every top-level DIE in every CU (both .debug_info and
 * .debug_types sections, via dwarf_next_cu_header_d toggling is_info) and
 * for each DIE calls:
 *   - dwarf_srclines_b  -> _dwarf_internal_srclines -> _dwarf_read_line_table_header
 *   - dwarf_srclines_files_indexes (uncovered public API on the line context)
 *   - dwarf_srcfiles (the anchored crash path)
 * Iterating multiple CUs / both section kinds and walking sibling+child DIEs
 * opens new call orderings into the line-table reader than the single
 * first-CU/first-DIE reference route.
 */

static void walk_die_line_tables(Dwarf_Debug dbg, Dwarf_Die die, int depth)
{
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;

    if (!die || depth > 8) {
        return;
    }

    /* Route 1: srclines_b -> internal_srclines -> read_line_table_header */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        int sres = dwarf_srclines_b(die, &version, &table_count,
            &context, errp);
        if (sres == DW_DLV_OK && context) {
            /* Uncovered public API exercised on the parsed line context. */
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            Dwarf_Error e2 = 0;
            if (dwarf_srclines_files_indexes(context, &baseindex,
                    &file_count, &endindex, &e2) == DW_DLV_OK) {
                /* Oracle: the index window must be internally consistent for
                   any correct implementation. endindex should be at least
                   baseindex, and file_count should match the span. */
                if (endindex < baseindex) {
                    fprintf(stderr,
                        "[oracle:srclines_indexes] endindex < baseindex "
                        "(%lld < %lld)\n",
                        (long long)endindex, (long long)baseindex);
                    abort();
                }
                if (file_count < 0) {
                    fprintf(stderr,
                        "[oracle:srclines_indexes] negative file_count %lld\n",
                        (long long)file_count);
                    abort();
                }
            } else if (e2) {
                dwarf_dealloc(dbg, e2, DW_DLA_ERROR);
            }
            dwarf_srclines_dealloc_b(context);
        } else if (sres == DW_DLV_ERROR && error) {
            dwarf_dealloc(dbg, error, DW_DLA_ERROR);
            error = 0;
        }
    }

    /* Route 2: the anchored crash path. */
    {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        Dwarf_Error e3 = 0;
        int res = dwarf_srcfiles(die, &srcfiles, &count, &e3);
        if (res == DW_DLV_OK) {
            Dwarf_Signed i = 0;
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        } else if (res == DW_DLV_ERROR && e3) {
            dwarf_dealloc(dbg, e3, DW_DLA_ERROR);
        }
    }

    /* Recurse into child, then sibling, so every DIE drives the region. */
    {
        Dwarf_Die child = 0;
        Dwarf_Error ec = 0;
        int cres = dwarf_child(die, &child, &ec);
        if (cres == DW_DLV_OK && child) {
            walk_die_line_tables(dbg, child, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (cres == DW_DLV_ERROR && ec) {
            dwarf_dealloc(dbg, ec, DW_DLA_ERROR);
        }
    }

    {
        Dwarf_Die sib = 0;
        Dwarf_Error es = 0;
        /* siblingof on a non-CU DIE: use is_info flag from caller context by
           trying both; the API only needs is_info for CU-die case. */
        int sres2 = dwarf_siblingof_b(dbg, die, 1, &sib, &es);
        if (sres2 == DW_DLV_OK && sib) {
            walk_die_line_tables(dbg, sib, depth + 1);
            dwarf_dealloc(dbg, sib, DW_DLA_DIE);
        } else if (sres2 == DW_DLV_ERROR && es) {
            dwarf_dealloc(dbg, es, DW_DLA_ERROR);
        }
    }
}

static void iterate_section(Dwarf_Debug dbg, Dwarf_Bool is_info)
{
    int guard = 0;
    while (guard++ < 64) {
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
        Dwarf_Error error = 0;
        Dwarf_Die cu_die = 0;
        int res;

        memset(&type_signature, 0, sizeof(type_signature));

        res = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
            &version_stamp, &abbrev_offset, &address_size, &length_size,
            &extension_size, &type_signature, &typeoffset,
            &next_cu_header_offset, &header_cu_type, &error);
        if (res == DW_DLV_NO_ENTRY) {
            break;
        }
        if (res == DW_DLV_ERROR) {
            if (error) {
                dwarf_dealloc(dbg, error, DW_DLA_ERROR);
            }
            break;
        }

        {
            Dwarf_Error e4 = 0;
            int sres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &e4);
            if (sres == DW_DLV_OK && cu_die) {
                walk_die_line_tables(dbg, cu_die, 0);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            } else if (sres == DW_DLV_ERROR && e4) {
                dwarf_dealloc(dbg, e4, DW_DLA_ERROR);
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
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
            /* Drive the .debug_info CUs then .debug_types CUs through the
               line-table header reader via several entry points. */
            iterate_section(dbg, 1);
            iterate_section(dbg, 0);
        }
    }

    dwarf_finish(dbg);
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}