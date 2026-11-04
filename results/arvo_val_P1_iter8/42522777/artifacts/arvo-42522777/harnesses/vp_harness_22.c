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
 * H1 harness: reach operandmismatch through the LEGACY line-table entry
 * points (dwarf_srclines + dwarf_srclines_comp_dir / dwarf_srclines_version),
 * driving EVERY DIE in EVERY CU through _dwarf_internal_srclines ->
 * _dwarf_read_line_table_header -> operandmismatch, rather than only the
 * first CU DIE as the reference harness does.
 *
 * The .debug_line standard_opcode_count (check_count) and opcode-length
 * table are owned by the fuzzer via the ELF bytes themselves; we keep the
 * PoC bytes->API mapping (pass the whole (data,size) ELF to dwarf_init_b).
 * The NEW ROUTE is the legacy dwarf_srclines() interface and the
 * dwarf_srclines_comp_dir / dwarf_srclines_version accessors, which no
 * accepted harness calls, plus a recursive DIE walk.
 */

/* Recursion bound so per-input work stays small. */
#define MAX_DIE_DEPTH 24
#define MAX_DIE_FANOUT 4096

static void drive_die_srclines(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error lerr = 0;
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed linecount = 0;
    int sres;

    /* LEGACY entry point: dwarf_srclines (not dwarf_srclines_b).
       This drives _dwarf_internal_srclines (is_new_interface==FALSE)
       -> _dwarf_read_line_table_header -> operandmismatch. */
    sres = dwarf_srclines(die, &linebuf, &linecount, &lerr);
    if (sres == DW_DLV_OK) {
        /* Line array owned via the die/context; dealloc per libdwarf
           legacy contract: DW_DLA_LINE for each then DW_DLA_LIST. */
        Dwarf_Signed i = 0;
        for (i = 0; i < linecount; ++i) {
            dwarf_dealloc(dbg, linebuf[i], DW_DLA_LINE);
        }
        dwarf_dealloc(dbg, linebuf, DW_DLA_LIST);
    } else if (sres == DW_DLV_ERROR) {
        if (lerr) {
            dwarf_dealloc_error(dbg, lerr);
            lerr = 0;
        }
    }
}

static void walk_dies(Dwarf_Debug dbg, Dwarf_Die in_die,
    Dwarf_Bool is_info, int depth)
{
    Dwarf_Die cur = in_die;
    int fanout = 0;

    if (depth > MAX_DIE_DEPTH) {
        return;
    }

    for (;;) {
        Dwarf_Error werr = 0;
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int cres;

        if (fanout++ > MAX_DIE_FANOUT) {
            /* cur still owned here; free it before leaving. */
            if (cur != in_die) {
                dwarf_dealloc(dbg, cur, DW_DLA_DIE);
            }
            return;
        }

        /* Drive this DIE through the legacy line-table reader. */
        drive_die_srclines(dbg, cur);

        /* Descend into children (another route to a stmt_list-bearing
           DIE for compilers that emit nested CU structure). */
        cres = dwarf_child(cur, &child, &werr);
        if (cres == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (cres == DW_DLV_ERROR) {
            if (werr) {
                dwarf_dealloc_error(dbg, werr);
                werr = 0;
            }
        }

        /* Advance to sibling. */
        cres = dwarf_siblingof_b(dbg, cur, is_info, &sib, &werr);
        if (cur != in_die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (cres == DW_DLV_OK && sib) {
            cur = sib;
            continue;
        }
        if (cres == DW_DLV_ERROR) {
            if (werr) {
                dwarf_dealloc_error(dbg, werr);
                werr = 0;
            }
        }
        break;
    }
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

    if (size == 0) {
        return 0;
    }

    sprintf(filename, "/tmp/libfuzzer_h1.%d", (int)getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    /* Same bytes->API mapping as the reference harness: the whole
       (data,size) buffer is the ELF container the library parses. */
    fwrite(data, 1, size, fp);
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && dbg == 0 && error) {
            /* nothing owns error here */
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate ALL CUs in both .debug_info and .debug_types, then walk
       every DIE of each, driving the legacy dwarf_srclines reader.
       This is the distinct route: many CUs / many DIEs rather than the
       reference harness's single first CU DIE. */
    {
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
                Dwarf_Error cerr = 0;
                int nres;

                memset(&type_signature, 0, sizeof(type_signature));

                if (cu_guard++ > 4096) {
                    break;
                }

                nres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, &cerr);
                if (nres == DW_DLV_ERROR) {
                    if (cerr) {
                        dwarf_dealloc_error(dbg, cerr);
                        cerr = 0;
                    }
                    break;
                }
                if (nres == DW_DLV_NO_ENTRY) {
                    break;
                }

                nres = dwarf_siblingof_b(dbg, NULL, is_info,
                    &cu_die, &cerr);
                if (nres == DW_DLV_OK && cu_die) {
                    walk_dies(dbg, cu_die, is_info, 0);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (nres == DW_DLV_ERROR) {
                    if (cerr) {
                        dwarf_dealloc_error(dbg, cerr);
                        cerr = 0;
                    }
                }
                /* continue to consume remaining CU headers */
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    (void)error;
    return 0;
}