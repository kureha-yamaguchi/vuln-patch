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
 * H3: reach _dwarf_read_line_table_header / operandmismatch through a
 * DIFFERENT public entry point than the accepted set.
 *
 * The accepted harnesses drive dwarf_srclines_b (-> _dwarf_internal_srclines)
 * and dwarf_srcfiles.  This harness instead takes the _dwarf_internal_printlines
 * route: dwarf_print_lines() and dwarf_check_lineheader_b() are public entry
 * points that call into _dwarf_internal_printlines, which itself calls
 * _dwarf_read_line_table_header with the same unchecked prologue counts.
 *
 * We let libFuzzer mutate the whole ELF container (the recorded PoC seeds it),
 * so the experimental / v2 / v4 / v5 line-table version field and the
 * standard_opcode_lengths table that feed operandmismatch are all under
 * fuzzer control.  We take the "only line header" and "full print" paths that
 * the existing harnesses do not exercise, before ever touching dwarf_srcfiles.
 */

/* Public entry points used:
 *   dwarf_print_lines         -> _dwarf_internal_printlines -> _dwarf_read_line_table_header
 *   dwarf_check_lineheader_b  -> _dwarf_internal_printlines (only_line_header)
 * Neither is in the accepted-call list, so this opens a new route.
 */

static int g_init_done;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    int fuzz_fd = -1;
    FILE *fp = 0;
    Dwarf_Debug dbg = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;

    if (!g_init_done) {
        g_init_done = 1;
    }

    /* Need at least a minimal ELF-ish header to bother; let the library judge. */
    if (size < 16) {
        return 0;
    }

    sprintf(filename, "/tmp/libfuzzer_h3.%d", getpid());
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
        if (res == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Walk every CU in both .debug_info and .debug_types, driving the
       line-table reader via the print/check entry points (new route). */
    {
        Dwarf_Bool is_info = 1;
        int pass = 0;
        for (pass = 0; pass < 2; ++pass, is_info = 0) {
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
                int ncres;

                memset(&type_signature, 0, sizeof(type_signature));

                ncres = dwarf_next_cu_header_d(
                    dbg, is_info, &cu_header_length, &version_stamp,
                    &abbrev_offset, &address_size, &length_size,
                    &extension_size, &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, errp);
                if (ncres == DW_DLV_ERROR) {
                    if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
                    break;
                }
                if (ncres == DW_DLV_NO_ENTRY) {
                    break;
                }

                ncres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (ncres != DW_DLV_OK) {
                    if (ncres == DW_DLV_ERROR && error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                    continue;
                }

                /* ---- NEW ROUTE 1: header-only check path.
                   dwarf_check_lineheader_b -> _dwarf_internal_printlines
                   (only_line_header) -> _dwarf_read_line_table_header
                   -> operandmismatch. The accepted harnesses never call this
                   before an explicit srclines call; drive it first so the fixed
                   build explores it fully. */
                {
                    int lineheader_errcount = 0;
                    int cres;
                    cres = dwarf_check_lineheader_b(cu_die,
                        &lineheader_errcount, errp);
                    if (cres == DW_DLV_ERROR && error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                }

                /* ---- NEW ROUTE 2: full line printing path.
                   dwarf_print_lines -> _dwarf_internal_printlines
                   (full) -> _dwarf_read_line_table_header -> operandmismatch,
                   exercising the opcode-length table loop on potentially
                   experimental/v4/v5 prologues carved from the fuzz bytes. */
                {
                    int print_errcount = 0;
                    int pres;
                    pres = dwarf_print_lines(cu_die, errp, &print_errcount);
                    if (pres == DW_DLV_ERROR && error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                }

                /* ---- Anchor: the original crash site via dwarf_srcfiles.
                   Reached last, after the two new routes have run, so that on
                   the fixed build the whole harness executes and keeps probing. */
                {
                    Dwarf_Signed count = 0;
                    char **srcfiles = 0;
                    int sres;
                    sres = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
                    if (sres == DW_DLV_OK) {
                        Dwarf_Signed i;
                        for (i = 0; i < count; ++i) {
                            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                        }
                        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
                    } else if (sres == DW_DLV_ERROR && error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                }

                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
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