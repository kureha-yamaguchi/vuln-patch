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
 * Sibling-bug harness targeting the double-free root cause inside
 * _dwarf_read_line_table_header, reached through dwarf_srclines_b ->
 * _dwarf_internal_srclines.  The crash stack shows a buffer allocated at
 * dwarf_line_table_reader_common.h:782 and freed twice (the second free at
 * :990) during line-table header parsing for a single CU.
 *
 * The root cause is that line-context / line-table-header resources held by
 * the Dwarf_Line_Context can be released once during an error-recovery path
 * in _dwarf_read_line_table_header and then released again when the caller
 * (or a later dealloc) walks the same context.  Any CU whose stmt_list
 * attribute points at a malformed .debug_line header can exercise this.
 *
 * To hunt siblings we:
 *   - keep the reference harness's exact bytes->file->dwarf_init_b mapping so
 *     the recorded PoC remains a valid seed;
 *   - iterate over ALL CUs (not just the first), so a malformed line table on
 *     any CU — including a second/third CU — is reached;
 *   - for each CU, drive dwarf_srclines_b directly (the crash frame), then
 *     exercise the context-consuming / context-freeing sibling entry points
 *     (dwarf_srclines_from_linecontext, dwarf_srclines_two_level_from_linecontext,
 *     dwarf_srclines_dealloc_b) which touch the same allocation lifetime;
 *   - additionally call dwarf_srclines_b a SECOND time on the same die to probe
 *     re-entrant / repeated header parsing of the identical malformed table.
 */

static void drive_srclines_for_die(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;

    /* Precede with the same validation/print calls the reference does; these
       walk the same line-table header region without consuming the context. */
    int lineheader_errcount = 0;
    dwarf_check_lineheader_b(die, &lineheader_errcount, errp);
    if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
    dwarf_print_lines(die, errp, &lineheader_errcount);
    if (error) { dwarf_dealloc_error(dbg, error); error = 0; }

    /* --- Primary crash route: dwarf_srclines_b -> _dwarf_internal_srclines
           -> _dwarf_read_line_table_header --- */
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
    if (error) { dwarf_dealloc_error(dbg, error); error = 0; }

    if (sres == DW_DLV_OK && context) {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed count = 0;

        /* Consume the context via the single-level accessor. */
        int r = dwarf_srclines_from_linecontext(context, &linebuf, &count,
            errp);
        if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
        (void)r;

        /* Two-level accessor over the same context (same header region). */
        Dwarf_Line *linebuf_actuals = 0;
        Dwarf_Signed count_actuals = 0;
        Dwarf_Line *lb2 = 0;
        Dwarf_Signed c2 = 0;
        r = dwarf_srclines_two_level_from_linecontext(context, &lb2, &c2,
            &linebuf_actuals, &count_actuals, errp);
        if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
        (void)r;

        /* Metadata accessors that walk context-owned arrays. */
        Dwarf_Unsigned secoff = 0;
        dwarf_srclines_table_offset(context, &secoff, errp);
        if (error) { dwarf_dealloc_error(dbg, error); error = 0; }

        const char *compdir = 0;
        dwarf_srclines_comp_dir(context, &compdir, errp);
        if (error) { dwarf_dealloc_error(dbg, error); error = 0; }

        Dwarf_Unsigned ver2 = 0;
        Dwarf_Small tc2 = 0;
        dwarf_srclines_version(context, &ver2, &tc2, errp);
        if (error) { dwarf_dealloc_error(dbg, error); error = 0; }

        /* Free the context: the dealloc path walks the same file-entry /
           header allocations implicated in the double-free. */
        dwarf_srclines_dealloc_b(context);
        context = 0;
    } else if (context) {
        /* Defensive: free even on the odd OK-with-context path. */
        dwarf_srclines_dealloc_b(context);
        context = 0;
    }

    /* --- Re-entrant probe: parse the SAME malformed line-table header again
           on the same die.  A header whose resources were released during a
           recovery path may be re-released on this second parse. --- */
    {
        Dwarf_Unsigned version2 = 0;
        Dwarf_Small table_count2 = 0;
        Dwarf_Line_Context context2 = 0;
        int s2 = dwarf_srclines_b(die, &version2, &table_count2, &context2,
            errp);
        if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
        if (s2 == DW_DLV_OK && context2) {
            dwarf_srclines_dealloc_b(context2);
            context2 = 0;
        } else if (context2) {
            dwarf_srclines_dealloc_b(context2);
            context2 = 0;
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
    if (size) {
        fwrite(data, size, 1, fp);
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

    /* Walk every CU so malformed line tables on any CU are reached, not just
       the first.  This widens the route into _dwarf_read_line_table_header. */
    Dwarf_Bool is_info = 1;
    int pass = 0;
    for (pass = 0; pass < 2; ++pass) {
        /* pass 0: .debug_info, pass 1: .debug_types */
        is_info = (pass == 0) ? 1 : 0;

        int guard = 0;
        for (guard = 0; guard < 4096; ++guard) {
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
            int ncu;

            memset(&type_signature, 0, sizeof(type_signature));

            error = 0;
            ncu = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, &error);
            if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
            if (ncu == DW_DLV_NO_ENTRY) {
                break;  /* end of this section's CUs */
            }
            if (ncu != DW_DLV_OK) {
                break;
            }

            Dwarf_Die cu_die = 0;
            error = 0;
            int sib = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
            if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
            if (sib == DW_DLV_OK && cu_die) {
                drive_srclines_for_die(dbg, cu_die);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                cu_die = 0;
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}