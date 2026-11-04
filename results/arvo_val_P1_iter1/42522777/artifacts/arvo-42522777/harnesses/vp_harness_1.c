/* Copyright 2021 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at
      http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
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
 * Sibling-bug harness for the heap-buffer-overflow in operandmismatch()
 * reached via _dwarf_read_line_table_header() from dwarf_srcfiles().
 *
 * Root cause: _dwarf_read_line_table_header() builds the "standard opcode
 * lengths" table and later compares it against a known-good reference table
 * via operandmismatch(), which indexes both `table[i]` and `linetable[i]`
 * up to check_count without a hard bound relative to the section bytes that
 * were actually mapped.  operandmismatch's own bound check uses `i >
 * table_length` (off-by-one and wrong direction) and it reads linetable[i]
 * even when i exceeds the mapped section.  The reference harness only drives
 * dwarf_srcfiles through examplee(); the line-table header is parsed from the
 * SAME section by several public entry points, each of which calls
 * _dwarf_read_line_table_header() -> operandmismatch() with the same section
 * buffer.  Driving those alternate entry points exercises the same buggy
 * comparison along paths the reference harness does not take.
 *
 * ANCHOR: feed (data,size) to dwarf_init_b exactly like the reference harness
 * (write to a temp file, open, init). Then EXPLORE: for every CU, every DIE,
 * drive dwarf_srcfiles, dwarf_srclines_b, dwarf_check_lineheader_b,
 * dwarf_print_lines and the two-level srclines interfaces -- all of which
 * funnel into _dwarf_read_line_table_header/operandmismatch.
 */

static void exercise_die(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    int res = 0;

    /* Path 1: dwarf_srcfiles (the originally crashing entry point). */
    {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        Dwarf_Signed i = 0;

        res = dwarf_srcfiles(die, &srcfiles, &count, errp);
        if (res == DW_DLV_OK) {
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        }
    }

    /* Path 2: line-header check -- goes through _dwarf_internal_printlines
       -> _dwarf_read_line_table_header -> operandmismatch. */
    {
        int lineheader_errcount = 0;
        dwarf_check_lineheader_b(die, &lineheader_errcount, errp);
    }

    /* Path 3: print_lines -- another route into the same header parser,
       and into _dwarf_print_header_issue when operandmismatch reports a
       mismatch. */
    {
        int errcount = 0;
        dwarf_print_lines(die, errp, &errcount);
    }

    /* Path 4: dwarf_srclines_b -> _dwarf_internal_srclines ->
       _dwarf_read_line_table_header -> operandmismatch, plus the
       from_linecontext and two-level followups. */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;

        res = dwarf_srclines_b(die, &version, &table_count, &context, errp);
        if (res == DW_DLV_OK && context) {
            Dwarf_Line *linebuf = 0;
            Dwarf_Signed linecount = 0;
            int sres = 0;

            sres = dwarf_srclines_from_linecontext(context, &linebuf,
                &linecount, errp);
            (void)sres;

            {
                Dwarf_Line *linebuf2 = 0;
                Dwarf_Signed linecount2 = 0;
                Dwarf_Line *linebuf_actuals = 0;
                Dwarf_Signed linecount_actuals = 0;
                dwarf_srclines_two_level_from_linecontext(context,
                    &linebuf2, &linecount2,
                    &linebuf_actuals, &linecount_actuals, errp);
            }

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
}

static void walk_dies(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Bool is_info,
    Dwarf_Error *errp, int depth)
{
    Dwarf_Die cur = die;
    int limit = 0;

    if (depth > 8) {
        return;
    }
    while (cur && limit < 4096) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int res;

        ++limit;

        exercise_die(dbg, cur, errp);

        res = dwarf_child(cur, &child, errp);
        if (res == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, errp, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        }

        res = dwarf_siblingof_b(dbg, cur, is_info, &sib, errp);
        if (cur != die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (res != DW_DLV_OK || !sib) {
            cur = 0;
            break;
        }
        cur = sib;
    }
    /* `die` itself is owned by caller; trailing `cur` (if reassigned) freed. */
    if (cur && cur != die) {
        dwarf_dealloc(dbg, cur, DW_DLA_DIE);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp = 0;
    int fuzz_fd = -1;
    Dwarf_Debug dbg = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    /* Keep the reference harness's bytes->API mapping: raw bytes written to
       a temp file, opened, handed to dwarf_init_b. No re-encoding. */
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", (int)getpid());

    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, size, 1, fp);
    }
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res == DW_DLV_OK) {
        Dwarf_Bool is_info_modes[2];
        int m;

        is_info_modes[0] = 1; /* .debug_info */
        is_info_modes[1] = 0; /* .debug_types */

        for (m = 0; m < 2; ++m) {
            Dwarf_Bool is_info = is_info_modes[m];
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

                if (++cu_guard > 4096) {
                    break;
                }

                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset, &next_cu_header_offset,
                    &header_cu_type, errp);
                if (cres == DW_DLV_NO_ENTRY) {
                    break;
                }
                if (cres != DW_DLV_OK) {
                    /* Error: stop iterating this section cleanly. */
                    break;
                }

                cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (cres == DW_DLV_OK && cu_die) {
                    walk_dies(dbg, cu_die, is_info, errp, 0);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                }
            }
        }

        dwarf_finish(dbg);
    }

    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}