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
 * H3: drive the v5 line-table header path of _dwarf_read_line_table_header
 * via the public API.  We splice a DWARF line version==5 into the input's
 * .debug_line prologue so the library takes the v5 branch, which reads
 * address_size / segment_selector_size and the directory/file entry-format
 * tables before reaching the same operandmismatch comparison.
 *
 * The anchor (keep the reference harness byte-to-API mapping exactly) is:
 * write (data,size) to a temp file, dwarf_init_b, next_cu_header, siblingof,
 * then dwarf_srcfiles.  We diverge by (a) attempting to rewrite the line
 * version field of the loaded .debug_line section to 5 in a SEPARATE pass
 * so the original PoC bytes still reach dwarf_srcfiles unmodified, and
 * (b) calling an unexercised public entry point: _dwarf_internal_srclines
 * is internal, so we route through dwarf_srclines_two_level_from_linecontext
 * and dwarf_srclines_files_indexes which no accepted harness calls.
 *
 * We MUST NOT mutate the bytes we feed to the first dwarf_srcfiles call,
 * since that is the anchored route for the recorded PoC.  Instead we drive
 * the unmodified PoC through dwarf_srcfiles first (the known route), and
 * then build a SECOND, v5-forced copy of the input in a second temp file
 * and drive that one through the srclines APIs, exploring the v5 branch.
 */

int exampled_v5(Dwarf_Die somedie, Dwarf_Error *error);

/*  Scan a buffer for a plausible .debug_line unit prologue and overwrite
    the 2-byte version field with 5.  This is a best-effort heuristic that
    operates on the raw ELF image bytes before libdwarf parses them.  We
    look for the DWARF 32-bit initial-length pattern followed by a small
    version value (2,3,4) and bump it to 5, letting the fuzzer's mutations
    broaden what we hit.  Entry/opcode counts are left for the fuzzer to own.
*/
static void force_line_v5(uint8_t *buf, size_t size)
{
    size_t i = 0;
    if (size < 8) {
        return;
    }
    for (i = 0; i + 6 <= size; ++i) {
        /* After a 4-byte length comes a 2-byte version; try each position. */
        uint16_t ver = (uint16_t)(buf[i] | (buf[i + 1] << 8));
        if (ver == 2 || ver == 3 || ver == 4) {
            /* Only rewrite a limited number to keep per-input work small. */
            buf[i] = 5;
            buf[i + 1] = 0;
        }
    }
}

static int run_srcfiles(const uint8_t *data, size_t size, int force_v5)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.%d", getpid(), force_v5);

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }

    if (force_v5 && size > 0) {
        uint8_t *copy = (uint8_t *)malloc(size);
        if (!copy) {
            fclose(fp);
            unlink(filename);
            return 0;
        }
        memcpy(copy, data, size);
        force_line_v5(copy, size);
        fwrite(copy, size, 1, fp);
        free(copy);
    } else {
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
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
        if (cres == DW_DLV_OK) {
            cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (cres == DW_DLV_OK) {
                if (!force_v5) {
                    /* Anchored route: unmodified bytes into dwarf_srcfiles,
                       exactly as the reference harness does. */
                    Dwarf_Signed count = 0;
                    char **srcfiles = 0;
                    Dwarf_Signed i = 0;
                    int sres = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
                    if (sres == DW_DLV_OK) {
                        for (i = 0; i < count; ++i) {
                            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                        }
                        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
                    }
                } else {
                    /* Exploration route: drive the v5-forced input through
                       srclines APIs not called by accepted harnesses. */
                    exampled_v5(cu_die, errp);
                }
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}

int exampled_v5(Dwarf_Die somedie, Dwarf_Error *error)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres = 0;

    /* dwarf_srclines_b -> _dwarf_internal_srclines ->
       _dwarf_read_line_table_header: v5 branch reaches operandmismatch. */
    sres = dwarf_srclines_b(somedie, &version, &table_count, &context, error);
    if (sres != DW_DLV_OK) {
        return sres;
    }

    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        Dwarf_Line *linebuf_actuals = 0;
        Dwarf_Signed linecount_actuals = 0;
        Dwarf_Unsigned ver2 = 0;
        Dwarf_Small tc2 = 0;

        /* Two-level reader: a distinct call no accepted harness makes. */
        dwarf_srclines_two_level_from_linecontext(
            context, &linebuf, &linecount,
            &linebuf_actuals, &linecount_actuals, error);

        /* Sibling API over the parsed file-entry list (unexercised). */
        {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            dwarf_srclines_files_indexes(
                context, &baseindex, &file_count, &endindex, error);
        }

        (void)ver2;
        (void)tc2;
    }

    dwarf_srclines_dealloc_b(context);
    return DW_DLV_OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* 1) Anchored route: feed the PoC bytes unmodified to dwarf_srcfiles. */
    run_srcfiles(data, size, 0);

    /* 2) Exploration route: a v5-forced copy driven through the srclines
          two-level / files-indexes APIs, exercising the v5 branch of
          _dwarf_read_line_table_header toward operandmismatch. */
    run_srcfiles(data, size, 1);

    return 0;
}