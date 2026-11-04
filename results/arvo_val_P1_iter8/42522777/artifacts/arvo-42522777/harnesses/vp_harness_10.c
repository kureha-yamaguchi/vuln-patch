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
 * H5: _dwarf_internal_srclines.
 *
 * Route into operandmismatch / _dwarf_read_line_table_header via the
 * dwarf_srclines_b() family rather than dwarf_srcfiles().  Both funnel
 * through _dwarf_read_line_table_header, but srclines goes through
 * _dwarf_internal_srclines(die, is_new_interface=TRUE, ...), a distinct
 * caller the fix may not have hardened.
 *
 * Byte-to-API mapping is kept IDENTICAL to the reference harness
 * (write (data,size) to a temp file, dwarf_init_b, next_cu_header_d,
 * siblingof_b) so the recorded PoC remains a valid seed.  The divergence
 * is that we drive the CU DIE through dwarf_srclines_b /
 * dwarf_srclines_from_linecontext / dwarf_srclines_files_indexes
 * (none called by any accepted harness in that order as the primary
 * route) BEFORE falling back to dwarf_srcfiles.
 */

/* Drive the srclines path: reaches _dwarf_internal_srclines ->
   _dwarf_read_line_table_header -> operandmismatch. */
static void drive_srclines(Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Small    table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres = 0;

    sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
    if (sres != DW_DLV_OK) {
        return;
    }

    /* Pull the per-CU line records out of the context.  This exercises
       the header-derived counts again via the new interface. */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        int fres = dwarf_srclines_from_linecontext(context,
            &linebuf, &linecount, errp);
        (void)fres;
    }

    /* Two-level path: a different consumer of the same line_context,
       reaching operandmismatch's sibling reads through a distinct
       call into the header-parsed state. */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        Dwarf_Line *linebuf_actuals = 0;
        Dwarf_Signed linecount_actuals = 0;
        int tres = dwarf_srclines_two_level_from_linecontext(context,
            &linebuf, &linecount,
            &linebuf_actuals, &linecount_actuals, errp);
        (void)tres;
    }

    /* Files-indexes sibling API: consumes the file-entry counts that
       _dwarf_read_line_table_header built from untrusted header fields
       (the same class of unchecked count that operandmismatch trusts). */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        int ires = dwarf_srclines_files_indexes(context,
            &baseindex, &file_count, &endindex, errp);
        (void)ires;
    }

    dwarf_srclines_dealloc_b(context);
}

/* The known-site fallback (dwarf_srcfiles), kept so that on a FIXED build
   the whole harness still runs and the srclines route above is explored
   first.  Not the primary route for this harness. */
static int drive_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = dwarf_srcfiles(die, &srcfiles, &count, errp);
    if (res != DW_DLV_OK) {
        return res;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    return DW_DLV_OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp = 0;
    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    /* Byte-to-API mapping identical to the reference harness:
       the raw (data,size) bytes become the on-disk ELF object. */
    sprintf(filename, "/tmp/libfuzzer_srclines.%d", (int)getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, 1, size, fp);
    }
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
        static const Dwarf_Sig8 zerosignature;

        type_signature = zerosignature;

        /* Walk CUs; for each sibling CU DIE drive the srclines route
           (primary) and then the srcfiles route (fallback).  The loop
           lets inputs with multiple CUs exercise repeated header reads. */
        for (;;) {
            Dwarf_Die cu_die = 0;

            cres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (cres != DW_DLV_OK) {
                break;
            }

            cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (cres == DW_DLV_OK && cu_die) {
                /* Primary new route for this harness: srclines family. */
                drive_srclines(cu_die, errp);
                /* Fallback to the known-site API so the fixed build still
                   fully exercises both routes. */
                drive_srcfiles(dbg, cu_die, errp);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            }
        }
    }

    if (error) {
        dwarf_dealloc(dbg, error, DW_DLA_ERROR);
    }
    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}