/* Copyright 2021 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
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
 * H5 harness: reach operandmismatch / _dwarf_read_line_table_header via
 * _dwarf_internal_srclines rather than dwarf_srcfiles.
 *
 * Route-in: dwarf_init_b -> dwarf_next_cu_header_d -> dwarf_siblingof_b ->
 *           dwarf_srclines_b (-> _dwarf_internal_srclines ->
 *           _dwarf_read_line_table_header -> operandmismatch)
 *           then dwarf_srclines_from_linecontext,
 *           dwarf_srclines_two_level_from_linecontext,
 *           dwarf_srclines_files_indexes.
 *
 * The reference harness reaches operandmismatch through dwarf_srcfiles().
 * This one deliberately AVOIDS dwarf_srcfiles entirely on the main route,
 * driving the srclines public interface so the same untrusted
 * standard_opcode_count flows into operandmismatch along a different caller
 * chain (the one the srcfiles-only fix may not have hardened).
 *
 * The PoC-to-API mapping is preserved: the raw bytes become the ELF object
 * file consumed by dwarf_init_b, exactly like the reference harness. We do
 * not re-encode the bytes; the fuzzer's mutations of the .debug_line
 * prologue (standard_opcode_count etc.) drive the overflow. We do not
 * hard-code the PoC.
 */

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

    if (size < 64) {
        return 0;
    }

    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());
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

    /* Walk CU headers; for each, pull the top DIE and drive the srclines
       interface. This keeps the route exercising _dwarf_internal_srclines
       repeatedly rather than the single-CU srcfiles path. */
    for (;;) {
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
        Dwarf_Die cu_die = 0;
        int nres = 0;

        memset(&type_signature, 0, sizeof(type_signature));

        nres = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
        if (nres != DW_DLV_OK) {
            if (nres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
            break;
        }

        nres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (nres != DW_DLV_OK) {
            if (nres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
            /* continue to next CU header */
            continue;
        }

        {
            /* The anchored new route: srclines, not srcfiles. */
            Dwarf_Unsigned version = 0;
            Dwarf_Small table_count = 0;
            Dwarf_Line_Context line_context = 0;
            int sres = 0;

            sres = dwarf_srclines_b(cu_die, &version, &table_count,
                &line_context, errp);
            if (sres == DW_DLV_OK && line_context) {
                Dwarf_Line *linebuf = 0;
                Dwarf_Signed linecount = 0;
                int fres = 0;

                /* Single-level line buffer. */
                fres = dwarf_srclines_from_linecontext(line_context,
                    &linebuf, &linecount, errp);
                if (fres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }

                /* Two-level: drives a second consumption of the same
                   header-derived state through a distinct accessor. */
                {
                    Dwarf_Line *lb = 0;
                    Dwarf_Signed lc = 0;
                    Dwarf_Line *lb_actuals = 0;
                    Dwarf_Signed lc_actuals = 0;
                    int tres = dwarf_srclines_two_level_from_linecontext(
                        line_context, &lb, &lc, &lb_actuals, &lc_actuals,
                        errp);
                    if (tres == DW_DLV_ERROR && error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                }

                /* Exercise the file-index accessor on the same context;
                   this reads the file-entry counts derived from the same
                   prologue fields the overflow depends on. */
                {
                    Dwarf_Signed baseindex = 0;
                    Dwarf_Signed file_count = 0;
                    Dwarf_Signed endindex = 0;
                    int ires = dwarf_srclines_files_indexes(line_context,
                        &baseindex, &file_count, &endindex, errp);
                    if (ires == DW_DLV_ERROR && error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                }

                dwarf_srclines_dealloc_b(line_context);
                line_context = 0;
            } else if (sres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }

        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}