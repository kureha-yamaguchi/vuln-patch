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

/* Printf callback sink so dwarf_print_lines / dwarf_check_lineheader_b
   (which reach _dwarf_internal_printlines -> _dwarf_read_line_table_header
   -> operandmismatch along a route distinct from dwarf_srcfiles) can run
   without emitting noise and without us owning any string. */
static void sink_printf_cb(void *userdata, const char *data) {
    (void)userdata;
    (void)data;
}

/* Drive one CU DIE through several public line-table entry points.
   These reach _dwarf_read_line_table_header / operandmismatch through:
     - _dwarf_internal_printlines (via dwarf_print_lines / check_lineheader)
     - _dwarf_internal_srclines  (via dwarf_srclines_b)
   which are DIFFERENT callers than the dwarf_srcfiles anchor path.
   For the experimental two-level (version 0xf006) and DWARF5 (version 5)
   line table variants a mutated .debug_line header lands here with its own
   field layout, so opcode_base-1 can violate the bound on these routes. */
static void exercise_line_routes(Dwarf_Debug dbg, Dwarf_Die cu_die) {
    Dwarf_Error lerr = 0;
    int errcount = 0;

    /* Route A: print-lines / check-lineheader -> _dwarf_internal_printlines */
    (void)dwarf_check_lineheader_b(cu_die, &errcount, &lerr);
    if (lerr) { dwarf_dealloc_error(dbg, lerr); lerr = 0; }

    (void)dwarf_print_lines(cu_die, &lerr, &errcount);
    if (lerr) { dwarf_dealloc_error(dbg, lerr); lerr = 0; }

    /* Route B: dwarf_srclines_b -> _dwarf_internal_srclines.
       This decodes the full header (including the experimental/DWARF5
       branches) before any file-name building, so the two-level header
       fields drive operandmismatch here independent of dwarf_srcfiles. */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        int sres = dwarf_srclines_b(cu_die, &version, &table_count,
            &context, &lerr);
        if (sres == DW_DLV_OK && context) {
            Dwarf_Line *linebuf = 0;
            Dwarf_Signed count = 0;
            Dwarf_Line *linebuf_actuals = 0;
            Dwarf_Signed count_actuals = 0;

            /* Pull both single- and two-level results so the experimental
               (0xf006) two-level actuals path is traversed. */
            (void)dwarf_srclines_from_linecontext(context, &linebuf,
                &count, &lerr);
            if (lerr) { dwarf_dealloc_error(dbg, lerr); lerr = 0; }

            (void)dwarf_srclines_two_level_from_linecontext(context,
                &linebuf, &count,
                &linebuf_actuals, &count_actuals, &lerr);
            if (lerr) { dwarf_dealloc_error(dbg, lerr); lerr = 0; }

            {
                Dwarf_Signed baseindex = 0;
                Dwarf_Signed file_count = 0;
                Dwarf_Signed endindex = 0;
                (void)dwarf_srclines_files_indexes(context, &baseindex,
                    &file_count, &endindex, &lerr);
                if (lerr) { dwarf_dealloc_error(dbg, lerr); lerr = 0; }
            }

            dwarf_srclines_dealloc_b(context);
        } else if (lerr) {
            dwarf_dealloc_error(dbg, lerr);
            lerr = 0;
        }
    }
}

/* The ANCHOR: byte-identical to the reference harness's dwarf_srcfiles use. */
static int anchor_srcfiles(Dwarf_Debug dbg, Dwarf_Die somedie,
    Dwarf_Error *error) {
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = 0;

    res = dwarf_srcfiles(somedie, &srcfiles, &count, error);
    if (res != DW_DLV_OK) {
        return res;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    return DW_DLV_OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    /* SAME byte-to-API mapping as the reference harness: raw bytes -> file. */
    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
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
            /* Register a quiet printf sink so dwarf_print_lines path runs
               fully (reaching _dwarf_internal_printlines) without flooding
               output or producing printf-related faults of its own. */
            dwarf_register_printf_callback(dbg, sink_printf_cb);

            Dwarf_Bool is_info = 0;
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
            int cu_count = 0;
            static const Dwarf_Sig8 zerosignature;

            /* Walk every CU: a mutation that forges a 0xf006 experimental
               or version-5 .debug_line header for a later CU's stmt_list
               still gets reached here. */
            while (cu_count < 64) {
                Dwarf_Die cu_die = 0;
                Dwarf_Error cuerr = 0;

                type_signature = zerosignature;
                res = dwarf_next_cu_header_d(
                    dbg, is_info, &cu_header_length, &version_stamp,
                    &abbrev_offset, &address_size, &length_size,
                    &extension_size, &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, &cuerr);
                if (res == DW_DLV_OK) {
                    int sres = dwarf_siblingof_b(dbg, NULL, is_info,
                        &cu_die, &cuerr);
                    if (sres == DW_DLV_OK && cu_die) {
                        /* NEW ROUTES first: drive the same CU DIE through
                           the print-lines and srclines_b line-table readers
                           (distinct callers of _dwarf_read_line_table_header)
                           before the anchored dwarf_srcfiles call. */
                        exercise_line_routes(dbg, cu_die);

                        /* ANCHOR: reproduces the recorded PoC crash path. */
                        {
                            Dwarf_Error sferr = 0;
                            anchor_srcfiles(dbg, cu_die, &sferr);
                            if (sferr) {
                                dwarf_dealloc_error(dbg, sferr);
                                sferr = 0;
                            }
                        }
                        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                    } else if (sres == DW_DLV_ERROR && cuerr) {
                        dwarf_dealloc_error(dbg, cuerr);
                        cuerr = 0;
                    }
                    ++cu_count;
                    continue;
                }
                if (res == DW_DLV_ERROR && cuerr) {
                    dwarf_dealloc_error(dbg, cuerr);
                    cuerr = 0;
                }
                break; /* DW_DLV_NO_ENTRY or error: done iterating. */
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