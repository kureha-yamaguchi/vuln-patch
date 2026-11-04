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
 * Sibling-bug harness for the operandmismatch heap-buffer-overflow.
 *
 * Root cause: _dwarf_read_line_table_header reads the "standard opcode
 * lengths" table (via operandmismatch comparing it against a known
 * default table) trusting a count field in the line-table header without
 * validating it against the section bounds.  operandmismatch indexes
 * linetable[i] for i up to check_count, which can run past the section end.
 *
 * The reference harness drives this through dwarf_srcfiles (crash-frame).
 * This harness anchors on the SAME byte->API mapping (whole file written to
 * a temp path, dwarf_init_b, first CU) but EXPLORES the OTHER entry paths
 * into _dwarf_read_line_table_header that the reference harness does not
 * exercise in the same order / combination:
 *
 *   - _dwarf_internal_srclines via dwarf_srclines_b (two-level interface)
 *   - the line-header-only route via dwarf_check_lineheader_b
 *   - dwarf_srclines_files_indexes on the produced context
 *   - repeated / re-entrant dwarf_srcfiles calls across siblings
 *
 * All of these call into _dwarf_read_line_table_header -> operandmismatch.
 * We also add an oracle: dwarf_srcfiles must never report a file count that
 * is negative, and a successful srclines context must agree with the file
 * index accounting (baseindex <= endindex, file_count == endindex-baseindex).
 */

static void oracle_fail(const char *id, const char *what) {
    fprintf(stderr, "[oracle:%s] %s\n", id, what);
    abort();
}

static void exercise_die(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp) {
    int res;

    /* Path A: dwarf_srcfiles (the original crash-frame path). */
    {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        res = dwarf_srcfiles(die, &srcfiles, &count, errp);
        if (res == DW_DLV_OK) {
            if (count < 0) {
                oracle_fail("srcfiles_negcount",
                    "dwarf_srcfiles returned negative file count");
            }
            Dwarf_Signed i;
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        }
    }

    /* Path B: line-header-only decode (only_line_header path into the
       same reader). */
    {
        int lineheader_errcount = 0;
        dwarf_check_lineheader_b(die, &lineheader_errcount, errp);
    }

    /* Path C: two-level srclines interface -> _dwarf_internal_srclines ->
       _dwarf_read_line_table_header. Different entry than dwarf_srcfiles. */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        int sres = dwarf_srclines_b(die, &version, &table_count,
            &context, errp);
        if (sres == DW_DLV_OK && context) {
            Dwarf_Line *linebuf = 0;
            Dwarf_Signed linecount = 0;
            Dwarf_Line *linebuf_act = 0;
            Dwarf_Signed linecount_act = 0;

            /* file index accounting oracle */
            {
                Dwarf_Signed baseindex = 0;
                Dwarf_Signed file_count = 0;
                Dwarf_Signed endindex = 0;
                int fres = dwarf_srclines_files_indexes(context,
                    &baseindex, &file_count, &endindex, errp);
                if (fres == DW_DLV_OK) {
                    if (baseindex > endindex) {
                        oracle_fail("files_idx_order",
                            "baseindex > endindex in line context");
                    }
                    if (file_count != (endindex - baseindex)) {
                        oracle_fail("files_idx_count",
                            "file_count != endindex - baseindex");
                    }
                }
            }

            sres = dwarf_srclines_two_level_from_linecontext(context,
                &linebuf, &linecount, &linebuf_act, &linecount_act, errp);
            (void)sres;

            dwarf_srclines_dealloc_b(context);
        }
    }

    /* Path D: re-entrant dwarf_srcfiles call to probe state reuse. */
    {
        Dwarf_Signed count2 = 0;
        char **srcfiles2 = 0;
        res = dwarf_srcfiles(die, &srcfiles2, &count2, errp);
        if (res == DW_DLV_OK) {
            Dwarf_Signed i;
            for (i = 0; i < count2; ++i) {
                dwarf_dealloc(dbg, srcfiles2[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles2, DW_DLA_LIST);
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
            /* Walk several CUs; drive each sibling/child DIE through the
               line-table reader via multiple entry points. */
            Dwarf_Bool is_info = 1;
            int cu_iter = 0;
            for (cu_iter = 0; cu_iter < 8; ++cu_iter) {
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
                int cres;

                memset(&type_signature, 0, sizeof(type_signature));
                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset, &next_cu_header_offset,
                    &header_cu_type, errp);
                if (cres != DW_DLV_OK) {
                    break;
                }

                Dwarf_Die cu_die = 0;
                int sres = dwarf_siblingof_b(dbg, NULL, is_info,
                    &cu_die, errp);
                if (sres == DW_DLV_OK && cu_die) {
                    exercise_die(dbg, cu_die, errp);

                    /* Descend into first child DIE too (another DIE that
                       may carry DW_AT_stmt_list -> same reader path). */
                    Dwarf_Die child = 0;
                    int chres = dwarf_child(cu_die, &child, errp);
                    if (chres == DW_DLV_OK && child) {
                        exercise_die(dbg, child, errp);
                        dwarf_dealloc(dbg, child, DW_DLA_DIE);
                    }

                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                }
            }
        }
    }

    if (dbg) {
        dwarf_finish(dbg);
    }
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}