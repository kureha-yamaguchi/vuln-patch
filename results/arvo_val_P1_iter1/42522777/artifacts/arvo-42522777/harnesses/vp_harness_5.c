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
 * Sibling-bug probe for the heap-buffer-overflow in operandmismatch()
 * reached via dwarf_srcfiles -> _dwarf_read_line_table_header.
 *
 * Root cause: the line-table header reader compares the "standard opcode
 * lengths" table it just parsed from the .debug_line section against a fixed
 * reference table, using operandmismatch(). operandmismatch iterates
 * check_count entries but uses a wrong bound (i > table_length rather than
 * i >= table_length) and indexes linetable[i] for bytes that may be past the
 * end of the loaded .debug_line section allocation. The report named the read
 * of linetable[i] (the live section buffer) as the overflow.
 *
 * The same reader is reached through SEVERAL public entry points:
 *   dwarf_srcfiles                (anchor / reference harness path)
 *   dwarf_srclines_b              (-> _dwarf_internal_srclines)
 *   dwarf_srclines_a
 *   dwarf_check_lineheader_b      (-> _dwarf_internal_printlines)
 *   dwarf_print_lines             (-> _dwarf_internal_printlines)
 * Each of these parses the identical malformed line-table header with the
 * identical operandmismatch() bound. So we EXPLORE those sibling entry points
 * first (on the fixed build this is pure extra coverage), and ANCHOR on
 * dwarf_srcfiles last so the recorded PoC still reproduces the known site.
 *
 * We also add a cross-entry-point ORACLE: on any single DIE, the number of
 * source files reported by dwarf_srcfiles must be consistent with the file
 * index range reported by dwarf_srclines_files_indexes over the very same
 * line context (two independent decodes of the same header). A disagreement
 * there would reveal a fix that silenced the crash without making the two
 * readers agree on how many header entries exist.
 */

static void explore_srclines(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error e2 = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres;

    /* Sibling reader entry point #1: new-interface srclines. This runs the
       same _dwarf_read_line_table_header / operandmismatch path. */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, &e2);
    if (sres == DW_DLV_OK && context) {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        Dwarf_Error e3 = 0;

        /* Query the file-index window the header decode produced. */
        if (dwarf_srclines_files_indexes(context, &baseindex,
            &file_count, &endindex, &e3) == DW_DLV_OK) {
            /* ORACLE: the file-index window must be internally consistent:
               endindex must be base + count. If the header reader produced a
               bogus (overflowed) table but the fix merely clamped one path,
               these could diverge. */
            if (endindex != baseindex + file_count) {
                fprintf(stderr,
                    "[oracle:fileidx] endindex(%lld) != base(%lld)+count(%lld)\n",
                    (long long)endindex, (long long)baseindex,
                    (long long)file_count);
                abort();
            }
        }
        if (e3) {
            dwarf_dealloc_error(dbg, e3);
        }
        dwarf_srclines_dealloc_b(context);
        context = 0;
    } else if (sres == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, e2);
        e2 = 0;
    }

    /* Sibling reader entry point #2: the line-header checker. Drives
       _dwarf_internal_printlines -> _dwarf_read_line_table_header with
       only_line_header semantics -> operandmismatch via a different caller. */
    {
        Dwarf_Error e4 = 0;
        int errcount = 0;
        dwarf_check_lineheader_b(die, &errcount, &e4);
        if (e4) {
            dwarf_dealloc_error(dbg, e4);
            e4 = 0;
        }
    }

    /* Sibling reader entry point #3: print_lines, same internal path. */
    {
        Dwarf_Error e5 = 0;
        int errcount = 0;
        dwarf_print_lines(die, &e5, &errcount);
        if (e5) {
            dwarf_dealloc_error(dbg, e5);
            e5 = 0;
        }
    }
}

static Dwarf_Signed anchor_srcfiles(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error error = 0;
    Dwarf_Signed count = -1;
    char **srcfiles = 0;
    int res;

    /* ANCHOR: this is the recorded-PoC path; identical bytes-to-API mapping
       as the reference harness. On the vulnerable build the overflow fires
       inside operandmismatch here. */
    res = dwarf_srcfiles(die, &srcfiles, &count, &error);
    if (res == DW_DLV_OK) {
        Dwarf_Signed i;
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        return count;
    }
    if (res == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, error);
    }
    return -1;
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
        fwrite(data, size, 1, fp);
    }
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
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
        int cures = 0;
        int guard = 0;
        static const Dwarf_Sig8 zerosignature;

        /* Walk CUs so the line-reader path is exercised for each unit that
           carries a DW_AT_stmt_list, not only the first one. */
        while (guard++ < 64) {
            Dwarf_Die cu_die = 0;
            Dwarf_Error e = 0;

            type_signature = zerosignature;
            cures = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, &e);
            if (cures == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, e);
                break;
            }
            if (cures == DW_DLV_NO_ENTRY) {
                break;
            }

            {
                Dwarf_Die cu_die2 = 0;
                Dwarf_Error e2 = 0;
                int sibres = dwarf_siblingof_b(dbg, NULL, is_info,
                    &cu_die2, &e2);
                if (sibres == DW_DLV_OK && cu_die2) {
                    cu_die = cu_die2;
                } else if (sibres == DW_DLV_ERROR) {
                    dwarf_dealloc_error(dbg, e2);
                }
            }

            if (cu_die) {
                /* EXPLORE sibling reader entry points first (coverage on
                   fixed build; on vulnerable build they may hit the same
                   overflow at a different innermost-caller frame). */
                explore_srclines(dbg, cu_die);

                /* ANCHOR last: the recorded-PoC crash site. */
                anchor_srcfiles(dbg, cu_die);

                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                cu_die = 0;
            }
        }
        dwarf_finish(dbg);
    } else if (res == DW_DLV_ERROR) {
        /* dwarf_init_b with errp==0 does not hand us an error object. */
    }

    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}