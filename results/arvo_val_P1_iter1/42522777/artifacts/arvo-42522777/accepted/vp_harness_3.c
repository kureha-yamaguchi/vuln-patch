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
 * Root-cause probe for the operandmismatch heap-buffer-overflow.
 *
 * The crash is a READ past the end of the .debug_line section buffer
 * inside operandmismatch(), reached from _dwarf_read_line_table_header()
 * via dwarf_srcfiles().  The underlying assumption violated is that the
 * standard-opcode table declared in the line-table header actually fits
 * inside the allocated .debug_line section; the reader walks
 * check_count/table_length bytes of the live section buffer without a
 * hard bound tied to the real allocation.
 *
 * To find SIBLINGS we must drive the SAME parsed die into the SAME line
 * header reader through the OTHER public entry points that call
 * _dwarf_read_line_table_header():
 *     - dwarf_srclines_b (the "new interface" -> _dwarf_internal_srclines)
 *     - dwarf_check_lineheader_b / dwarf_print_lines
 *       (-> _dwarf_internal_printlines, the only-line-header path)
 * Each of these reaches operandmismatch along a path the original PoC
 * harness only partly exercised, and the srclines two-level / file-index
 * queries exercise the file-table decode region.
 *
 * To add evidence beyond the already-known crash we also apply a
 * metamorphic oracle: dwarf_srclines_files_indexes must report a
 * file_count that is consistent with the srcfile count reported by
 * dwarf_srcfiles for the same die.  Any correct implementation keeps
 * these in a fixed relation; a divergence larger than the known base
 * offset indicates line-table state the fix left inconsistent.
 *
 * EXPLORE-BEFORE-ANCHOR ordering:
 *   1) drive the srclines/print/check family first (these hit the
 *      line-header reader through _dwarf_internal_srclines /
 *      _dwarf_internal_printlines),
 *   2) then make the anchored dwarf_srcfiles() call that reproduces the
 *      recorded crash path.
 */

static void
explore_srclines(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error error = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres = 0;

    /* Only-line-header print/check path -> _dwarf_internal_printlines
       -> _dwarf_read_line_table_header -> operandmismatch. */
    {
        int lineheader_errcount = 0;
        Dwarf_Error e2 = 0;
        dwarf_check_lineheader_b(die, &lineheader_errcount, &e2);
        if (e2) {
            dwarf_dealloc_error(dbg, e2);
            e2 = 0;
        }
        dwarf_print_lines(die, &e2, &lineheader_errcount);
        if (e2) {
            dwarf_dealloc_error(dbg, e2);
            e2 = 0;
        }
    }

    /* New-interface srclines path -> _dwarf_internal_srclines
       -> _dwarf_read_line_table_header -> operandmismatch. */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, &error);
    if (sres != DW_DLV_OK) {
        if (error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        return;
    }

    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        int lres = dwarf_srclines_from_linecontext(context, &linebuf,
            &linecount, &error);
        if (lres != DW_DLV_OK) {
            if (error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }
    }

    /* Two-level variant: exercises the actuals line table decode. */
    {
        Dwarf_Line *lb = 0;
        Dwarf_Signed lc = 0;
        Dwarf_Line *lba = 0;
        Dwarf_Signed lca = 0;
        int tres = dwarf_srclines_two_level_from_linecontext(context,
            &lb, &lc, &lba, &lca, &error);
        if (tres != DW_DLV_OK && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    }

    /* File-index query region (decode_line_string_form etc.). */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        int fres = dwarf_srclines_files_indexes(context, &baseindex,
            &file_count, &endindex, &error);
        if (fres != DW_DLV_OK && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        } else if (fres == DW_DLV_OK) {
            /* Metamorphic oracle: compare with dwarf_srcfiles count. */
            Dwarf_Signed srccount = 0;
            char **srcfiles = 0;
            Dwarf_Error e3 = 0;
            int rres = dwarf_srcfiles(die, &srcfiles, &srccount, &e3);
            if (rres == DW_DLV_OK) {
                /*  The number of distinct source files reported by
                    dwarf_srcfiles must equal the span described by the
                    files-index metadata of the same line context:
                    (endindex - baseindex).  A correct implementation keeps
                    these consistent for any well-formed OR rejected-equally
                    line header. */
                Dwarf_Signed span = endindex - baseindex;
                if (span < 0) {
                    fprintf(stderr,
                        "[oracle:files_index_span] endindex(%lld) < "
                        "baseindex(%lld)\n",
                        (long long)endindex, (long long)baseindex);
                    abort();
                }
                if (srccount != span) {
                    fprintf(stderr,
                        "[oracle:srcfiles_vs_index] dwarf_srcfiles count "
                        "%lld != files_indexes span %lld "
                        "(base=%lld end=%lld file_count=%lld)\n",
                        (long long)srccount, (long long)span,
                        (long long)baseindex, (long long)endindex,
                        (long long)file_count);
                    abort();
                }
                {
                    Dwarf_Signed i = 0;
                    for (i = 0; i < srccount; ++i) {
                        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                    }
                    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
                }
            } else if (rres == DW_DLV_ERROR && e3) {
                dwarf_dealloc_error(dbg, e3);
                e3 = 0;
            }
        }
    }

    dwarf_srclines_dealloc_b(context);
    if (error) {
        dwarf_dealloc_error(dbg, error);
    }
}

/* Anchored reproduction path: identical bytes->API mapping as the
   reference harness, driving dwarf_srcfiles() -> operandmismatch. */
static void
anchor_srcfiles(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error error = 0;
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = dwarf_srcfiles(die, &srcfiles, &count, &error);
    if (res != DW_DLV_OK) {
        if (error) {
            dwarf_dealloc_error(dbg, error);
        }
        return;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp = 0;
    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    if (size == 0) {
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
        Dwarf_Die cu_die = 0;
        int ncres = 0;
        static const Dwarf_Sig8 zerosignature;

        memset(&type_signature, 0, sizeof(type_signature));
        type_signature = zerosignature;

        /* Iterate CUs so mutations that place a valid stmt_list in a
           later CU still reach the line-header reader. */
        for (;;) {
            ncres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, errp);
            if (ncres != DW_DLV_OK) {
                break;
            }
            cu_die = 0;
            if (dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp)
                == DW_DLV_OK && cu_die) {
                /* EXPLORE first: alternate entry points into the
                   line-table header reader. */
                explore_srclines(dbg, cu_die);
                /* THEN anchor: the recorded crash path. */
                anchor_srcfiles(dbg, cu_die);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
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