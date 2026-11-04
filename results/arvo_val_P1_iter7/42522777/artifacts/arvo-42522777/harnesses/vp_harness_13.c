/* Copyright 2021 Google LLC
Licensed under the Apache License, Version 2.0 (the "License"); */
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

/* New route to dwarf_srcfiles / _dwarf_read_line_table_header / operandmismatch
   via the public DWARF5/GNU macro API (_dwarf_internal_macro_context calls
   dwarf_srcfiles internally to build the file-name table). */
static void drive_macro_route(Dwarf_Debug dbg, Dwarf_Die cu_die) {
    Dwarf_Unsigned mversion = 0;
    Dwarf_Macro_Context mcontext = 0;
    Dwarf_Unsigned macro_unit_offset = 0;
    Dwarf_Unsigned number_of_ops = 0;
    Dwarf_Unsigned ops_total_byte_len = 0;
    Dwarf_Error merr = 0;
    int mres = 0;

    /* dwarf_get_macro_context -> _dwarf_internal_macro_context (DWARF5
       .debug_macro via DW_AT_macros). That internally calls dwarf_srcfiles
       on the CU DIE, which runs _dwarf_read_line_table_header and the
       unbounded operandmismatch read. */
    mres = dwarf_get_macro_context(cu_die,
        &mversion, &mcontext, &macro_unit_offset,
        &number_of_ops, &ops_total_byte_len, &merr);
    if (mres == DW_DLV_OK && mcontext) {
        Dwarf_Unsigned k = 0;
        for (k = 0; k < number_of_ops; ++k) {
            Dwarf_Unsigned op_start_section_offset = 0;
            Dwarf_Half macro_operator = 0;
            Dwarf_Half forms_count = 0;
            const Dwarf_Small *formcode_array = 0;
            int ores = dwarf_get_macro_op(mcontext, k,
                &op_start_section_offset, &macro_operator,
                &forms_count, &formcode_array, &merr);
            if (ores != DW_DLV_OK) {
                if (ores == DW_DLV_ERROR && merr) {
                    dwarf_dealloc_error(dbg, merr);
                    merr = 0;
                }
                break;
            }
        }
        dwarf_dealloc_macro_context(mcontext);
        mcontext = 0;
    } else if (mres == DW_DLV_ERROR && merr) {
        dwarf_dealloc_error(dbg, merr);
        merr = 0;
    }

    /* Also exercise the GNU .debug_macro (DW_AT_GNU_macros) offset-specified
       entry, a second public route into _dwarf_internal_macro_context. */
    {
        Dwarf_Unsigned gv = 0;
        Dwarf_Macro_Context gctx = 0;
        Dwarf_Unsigned gcount = 0;
        Dwarf_Unsigned glen = 0;
        Dwarf_Error gerr = 0;
        int gres = dwarf_get_macro_context_by_offset(cu_die,
            0, &gv, &gctx, &gcount, &glen, &gerr);
        if (gres == DW_DLV_OK && gctx) {
            dwarf_dealloc_macro_context(gctx);
            gctx = 0;
        } else if (gres == DW_DLV_ERROR && gerr) {
            dwarf_dealloc_error(dbg, gerr);
            gerr = 0;
        }
    }
}

/* Anchor: same byte-to-API mapping and call as the reference harness, so the
   recorded PoC still drives dwarf_srcfiles -> _dwarf_read_line_table_header
   -> operandmismatch exactly as before. */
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
            int cres = 0;
            Dwarf_Die cu_die = 0;
            static const Dwarf_Sig8 zerosignature;

            type_signature = zerosignature;
            cres = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (cres == DW_DLV_OK) {
                cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (cres == DW_DLV_OK) {
                    /* NEW ROUTE FIRST: drive the macro API, which reaches
                       dwarf_srcfiles -> _dwarf_read_line_table_header
                       -> operandmismatch through
                       _dwarf_internal_macro_context. On the fixed build
                       (where the operandmismatch overread is gone) this
                       whole route runs and the fuzzer explores the macro
                       header/format parsing that feeds the same region. */
                    drive_macro_route(dbg, cu_die);

                    /* ANCHOR: reproduce the original mapping so the recorded
                       PoC still reaches the crash site directly. */
                    anchor_srcfiles(dbg, cu_die, errp);

                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                }
            }
        }
    }
    free(errp);
    dwarf_finish(dbg);
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}