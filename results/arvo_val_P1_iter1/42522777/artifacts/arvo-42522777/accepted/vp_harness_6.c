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
 * Sibling-bug harness for the operandmismatch / _dwarf_read_line_table_header
 * root cause: the line-table header reader trusts length fields in the
 * .debug_line section and reads linetable[i]/table[i] without re-bounding
 * against the actual allocated section size.
 *
 * This harness differs from the reference fuzz_srcfiles.c in two ways:
 *   1. It EXPLORES BEFORE ANCHORING: for each CU DIE it first drives a set
 *      of other public entry points that route into the same line-table
 *      reader (dwarf_srclines_b / from_linecontext / files_indexes,
 *      dwarf_check_lineheader_b, dwarf_srclines_two_level_from_linecontext)
 *      and queries the parsed line context, reaching code paths that the
 *      pure dwarf_srcfiles path does not cover.
 *   2. It walks MULTIPLE CU headers / siblings so that re-entrant use of
 *      the reader on the same corrupt section is exercised.
 *   3. It adds a metamorphic/consistency ORACLE on the file-index bookkeeping
 *      returned by dwarf_srclines_files_indexes: the number of file entries
 *      reported (file_count) must agree with the span implied by the
 *      base/end indexes.  A line-table reader that overruns its backing
 *      store can produce inconsistent counts even when ASan does not fire;
 *      this oracle catches that where no sanitizer would.
 *
 * Only relations true of ANY correct implementation are asserted, and only
 * when the underlying library call returned DW_DLV_OK.
 */

static void explore_line_context(Dwarf_Die die)
{
    Dwarf_Error err = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context ctx = 0;
    int sres;

    /* Header-only check: routes through _dwarf_internal_printlines/
       _dwarf_read_line_table_header without materialising srcfiles. */
    {
        Dwarf_Error e2 = 0;
        int errcount = 0;
        dwarf_check_lineheader_b(die, &errcount, &e2);
        if (e2) {
            dwarf_dealloc(die ? 0 : 0, 0, 0); /* no-op guard */
        }
        if (e2) {
            /* dealloc error via the owning dbg is handled by finish; just
               drop our reference safely below. */
        }
    }

    sres = dwarf_srclines_b(die, &version, &table_count, &ctx, &err);
    if (sres != DW_DLV_OK) {
        return;
    }

    /* Query the file-index bookkeeping and apply the consistency oracle. */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        int fres = dwarf_srclines_files_indexes(ctx, &baseindex,
            &file_count, &endindex, &err);
        if (fres == DW_DLV_OK) {
            /* For any correct implementation the reported file_count must
               equal the number of indices in [baseindex, endindex), and
               none of these may be negative. */
            if (baseindex < 0 || file_count < 0 || endindex < 0) {
                fprintf(stderr,
                    "[oracle:files_indexes_negative] base=%lld count=%lld end=%lld\n",
                    (long long)baseindex, (long long)file_count,
                    (long long)endindex);
                abort();
            }
            if ((endindex - baseindex) != file_count) {
                fprintf(stderr,
                    "[oracle:files_indexes_span] base=%lld count=%lld end=%lld "
                    "span=%lld disagrees with count\n",
                    (long long)baseindex, (long long)file_count,
                    (long long)endindex,
                    (long long)(endindex - baseindex));
                abort();
            }
        }
    }

    /* Pull the actual line entries out of the context (new interface). */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        int lres = dwarf_srclines_from_linecontext(ctx, &linebuf,
            &linecount, &err);
        if (lres == DW_DLV_OK) {
            if (linecount < 0) {
                fprintf(stderr,
                    "[oracle:linecount_negative] linecount=%lld\n",
                    (long long)linecount);
                abort();
            }
            /* Touch a bounded prefix of the lines to force the reader to
               have produced valid line structures. */
            Dwarf_Signed i;
            Dwarf_Signed lim = linecount > 64 ? 64 : linecount;
            for (i = 0; i < lim; ++i) {
                Dwarf_Unsigned lineno = 0;
                Dwarf_Error e3 = 0;
                dwarf_lineno(linebuf[i], &lineno, &e3);
                if (e3) {
                    /* error object owned by dbg; left for finish */
                }
            }
        }
    }

    /* Two-level form: different internal route into the same reader. */
    {
        Dwarf_Line *lb = 0;
        Dwarf_Signed lc = 0;
        Dwarf_Line *lb_act = 0;
        Dwarf_Signed lc_act = 0;
        int tres = dwarf_srclines_two_level_from_linecontext(ctx,
            &lb, &lc, &lb_act, &lc_act, &err);
        if (tres == DW_DLV_OK) {
            if (lc < 0 || lc_act < 0) {
                fprintf(stderr,
                    "[oracle:twolevel_negative] lc=%lld lc_act=%lld\n",
                    (long long)lc, (long long)lc_act);
                abort();
            }
        }
    }

    dwarf_srclines_dealloc_b(ctx);
}

static void anchor_srcfiles(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error err = 0;
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    int res = dwarf_srcfiles(die, &srcfiles, &count, &err);
    if (res != DW_DLV_OK) {
        return;
    }
    Dwarf_Signed i;
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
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
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res != DW_DLV_OK) {
        if (dbg) {
            dwarf_finish(dbg);
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Walk every CU header, for both .debug_info and .debug_types, so the
       same corrupt .debug_line section is re-entered from several DIEs. */
    int pass;
    for (pass = 0; pass < 2; ++pass) {
        Dwarf_Bool is_info = (pass == 0) ? 1 : 0;
        int cu_guard = 0;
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

            cres = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
                &version_stamp, &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, &error);
            if (cres != DW_DLV_OK) {
                break;
            }

            cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
            if (cres == DW_DLV_OK && cu_die) {
                /* EXPLORE first: drive the sibling line-table entry points
                   so coverage is recorded before the anchored crash site. */
                explore_line_context(cu_die);

                /* ANCHOR last: the original crash path. */
                anchor_srcfiles(dbg, cu_die);

                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            }

            if (++cu_guard > 4096) {
                break;
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}