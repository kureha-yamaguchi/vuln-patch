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
 * H2 harness: reach _dwarf_read_line_table_header (and thus operandmismatch)
 * through the srclines family (dwarf_srclines_b / dwarf_srclines_from_linecontext)
 * -> _dwarf_internal_srclines, rather than through dwarf_srcfiles.
 *
 * We keep the reference harness's byte-to-API mapping EXACTLY for the PoC:
 * the whole (data,size) buffer is written verbatim to a temp file and opened
 * with dwarf_init_b, same CU-header walk, same cu_die.  Then we diverge:
 * instead of dwarf_srcfiles, we drive the srclines entry points so the
 * .debug_line prologue bytes (which the fuzzer owns) flow through the same
 * unchecked opcode-count / operandmismatch path along a different caller.
 */

/* Exercise the srclines-family route into _dwarf_read_line_table_header. */
static void drive_srclines(Dwarf_Debug dbg, Dwarf_Die somedie)
{
    Dwarf_Error error = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed linecount = 0;
    int sres = 0;

    /* New two-level interface entry: this is the alternate public path
       that lands in _dwarf_internal_srclines -> _dwarf_read_line_table_header
       with the same trusted standard_opcode_lengths/check_count. */
    sres = dwarf_srclines_b(somedie, &version, &table_count, &context, &error);
    if (sres != DW_DLV_OK) {
        if (sres == DW_DLV_ERROR && error) {
            dwarf_dealloc(dbg, error, DW_DLA_ERROR);
        }
        return;
    }

    /* Pull the actual line records; this forces the full prologue parse
       including the opcode table comparison (operandmismatch). */
    linebuf = 0;
    linecount = 0;
    sres = dwarf_srclines_from_linecontext(context, &linebuf, &linecount,
        &error);
    if (sres == DW_DLV_ERROR && error) {
        dwarf_dealloc(dbg, error, DW_DLA_ERROR);
        error = 0;
    }

    /* Also exercise the files-indexes accessor off the same context, a
       sibling reader that trusts the same parsed state. */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        int fres = dwarf_srclines_files_indexes(context, &baseindex,
            &file_count, &endindex, &error);
        if (fres == DW_DLV_ERROR && error) {
            dwarf_dealloc(dbg, error, DW_DLA_ERROR);
            error = 0;
        }
    }

    /* context (and linebuf) are owned by the library; free via the proper
       dealloc for the srclines context. */
    dwarf_srclines_dealloc_b(context);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    /* Keep the EXACT byte-to-API mapping of the reference harness:
       the whole input is the ELF file, written verbatim, no prefix. */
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
            int ires = 0;
            Dwarf_Die cu_die = 0;
            static const Dwarf_Sig8 zerosignature;

            type_signature = zerosignature;
            ires = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (ires == DW_DLV_OK) {
                ires = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (ires == DW_DLV_OK) {
                    /* H2: reach _dwarf_read_line_table_header via the
                       srclines family instead of dwarf_srcfiles. */
                    drive_srclines(dbg, cu_die);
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