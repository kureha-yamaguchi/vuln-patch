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
 * Root-cause probe for the heap-buffer-overflow in operandmismatch()
 * reached via dwarf_srcfiles -> _dwarf_read_line_table_header.
 *
 * The vulnerable comparison uses `i > table_length` (off-by-one and the
 * wrong bound) while indexing linetable[i], so a short "standard opcode
 * lengths" region in the .debug_line program lets it read past the
 * allocated section buffer.
 *
 * The reference harness drives ONE die through dwarf_srcfiles.  This
 * harness keeps that anchor (same byte-to-file mapping, no re-encoding)
 * but EXPLORES the same root cause along additional routes into
 * _dwarf_read_line_table_header: it walks every CU in the object, and
 * for each top-level die it drives the line-table reader through several
 * distinct public entry points (dwarf_srcfiles, dwarf_srclines_b,
 * dwarf_check_lineheader_b, dwarf_print_lines).  All of these ultimately
 * call _dwarf_read_line_table_header -> operandmismatch, so any CU whose
 * line program trips the bad bound will fault here regardless of which
 * entry point is used.
 */

static void drive_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = dwarf_srcfiles(die, &srcfiles, &count, errp);
    if (res == DW_DLV_OK) {
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    }
}

static void drive_srclines(Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
    if (sres == DW_DLV_OK) {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        int lres = dwarf_srclines_from_linecontext(context, &linebuf,
            &linecount, errp);
        (void)lres;
        /* Also exercise the files-indexes accessor on the context. */
        {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            dwarf_srclines_files_indexes(context, &baseindex,
                &file_count, &endindex, errp);
        }
        dwarf_srclines_dealloc_b(context);
    }
}

static void drive_lineheader(Dwarf_Die die, Dwarf_Error *errp)
{
    int errcount = 0;
    dwarf_check_lineheader_b(die, &errcount, errp);
    dwarf_print_lines(die, errp, &errcount);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, 1, size, fp);
    }
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = &error;

    int fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Walk every CU so mutations that place the bad line program in a
       later unit are still reached. Cap iterations to stay bounded. */
    int which = 0;
    for (which = 0; which < 2; ++which) {
        Dwarf_Bool is_info = which == 0 ? 1 : 0;
        int cu_guard = 0;
        for (cu_guard = 0; cu_guard < 256; ++cu_guard) {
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
            if (cres != DW_DLV_OK) {
                break;
            }

            cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (cres == DW_DLV_OK && cu_die) {
                /* Anchor route first: dwarf_srcfiles (the PoC's path). */
                drive_srcfiles(dbg, cu_die, errp);
                /* Sibling routes into the same line-header reader. */
                drive_srclines(cu_die, errp);
                drive_lineheader(cu_die, errp);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}