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
 * reached via dwarf_srcfiles() -> _dwarf_read_line_table_header().
 *
 * Root cause: _dwarf_read_line_table_header() parses the .debug_line
 * section header and compares standard-opcode-length tables
 * (operandmismatch) without properly bounding the comparison against the
 * actual section data that elf_load_nolibelf_section() allocated.  The
 * out-of-bounds READ happens because check_count / table_length let the
 * loop index past the allocated linetable buffer.
 *
 * The reference target drives dwarf_srcfiles on exactly one CU die.
 * To open additional routes into the SAME line-table-header parsing code
 * while keeping the PoC byte mapping (whole input written to a temp file,
 * parsed as an ELF), this harness:
 *   - iterates over multiple CUs (both is_info true and false),
 *   - walks siblings AND children of each CU die,
 *   - drives each die through dwarf_srcfiles (the anchor path, which
 *     calls _dwarf_read_line_table_header -> operandmismatch), AND
 *   - through dwarf_srclines_b / dwarf_check_lineheader_b, which reach
 *     _dwarf_read_line_table_header along the _dwarf_internal_srclines /
 *     _dwarf_internal_printlines call paths -- different callers of the
 *     same vulnerable parser.
 *
 * Byte mapping is identical to the reference harness: (data,size) is the
 * raw ELF file contents.  No re-encoding, no length prefix.
 */

static void drive_die_srcfiles(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error err = 0;
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    int res;

    /* Anchor path: dwarf_srcfiles -> _dwarf_read_line_table_header
       -> operandmismatch. */
    res = dwarf_srcfiles(die, &srcfiles, &count, &err);
    if (res == DW_DLV_OK) {
        Dwarf_Signed i;
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    } else if (res == DW_DLV_ERROR) {
        dwarf_dealloc(dbg, err, DW_DLA_ERROR);
        err = 0;
    }
}

static void drive_die_srclines(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error err = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres;
    int lineheader_errcount = 0;

    /* Alternate callers of _dwarf_read_line_table_header:
       check_lineheader -> _dwarf_internal_printlines, and
       srclines_b -> _dwarf_internal_srclines. */
    dwarf_check_lineheader_b(die, &lineheader_errcount, &err);
    if (err) {
        dwarf_dealloc(dbg, err, DW_DLA_ERROR);
        err = 0;
    }

    sres = dwarf_srclines_b(die, &version, &table_count, &context, &err);
    if (sres == DW_DLV_OK) {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        int fres = dwarf_srclines_from_linecontext(context, &linebuf,
            &linecount, &err);
        if (fres == DW_DLV_ERROR && err) {
            dwarf_dealloc(dbg, err, DW_DLA_ERROR);
            err = 0;
        }
        dwarf_srclines_dealloc_b(context);
    } else if (sres == DW_DLV_ERROR) {
        dwarf_dealloc(dbg, err, DW_DLA_ERROR);
        err = 0;
    }
}

/* Recursively walk a die subtree, driving each die through the
   line-table header parser via multiple entry points.  Bounded depth to
   avoid runaway recursion on hostile inputs. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Bool is_info,
    int depth)
{
    Dwarf_Error err = 0;
    Dwarf_Die cur = die;

    if (depth > 24) {
        return;
    }
    while (cur) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int cres;
        int sres;

        drive_die_srcfiles(dbg, cur);
        drive_die_srclines(dbg, cur);

        cres = dwarf_child(cur, &child, &err);
        if (cres == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (cres == DW_DLV_ERROR) {
            dwarf_dealloc(dbg, err, DW_DLA_ERROR);
            err = 0;
        }

        sres = dwarf_siblingof_b(dbg, cur, is_info, &sib, &err);
        if (cur != die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (sres == DW_DLV_OK && sib) {
            cur = sib;
        } else {
            if (sres == DW_DLV_ERROR) {
                dwarf_dealloc(dbg, err, DW_DLA_ERROR);
                err = 0;
            }
            cur = 0;
        }
    }
}

static void process_section(Dwarf_Debug dbg, Dwarf_Bool is_info)
{
    Dwarf_Error err = 0;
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
        int res;

        memset(&type_signature, 0, sizeof(type_signature));

        if (cu_guard++ > 4096) {
            break;
        }

        res = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
            &version_stamp, &abbrev_offset, &address_size, &length_size,
            &extension_size, &type_signature, &typeoffset,
            &next_cu_header_offset, &header_cu_type, &err);
        if (res == DW_DLV_ERROR) {
            dwarf_dealloc(dbg, err, DW_DLA_ERROR);
            err = 0;
            continue;
        }
        if (res != DW_DLV_OK) {
            break; /* DW_DLV_NO_ENTRY: done with this section */
        }

        res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &err);
        if (res == DW_DLV_OK && cu_die) {
            walk_dies(dbg, cu_die, is_info, 0);
            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc(dbg, err, DW_DLA_ERROR);
            err = 0;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    int fuzz_fd;
    Dwarf_Debug dbg = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;
    int res;

    /* Same bytes-to-file mapping as the reference harness. */
    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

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

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg,
        errp);
    if (res == DW_DLV_OK) {
        /* Drive both .debug_info and .debug_types CU streams so the
           line-table-header parser is reached from every available CU. */
        process_section(dbg, /*is_info=*/1);
        process_section(dbg, /*is_info=*/0);
        dwarf_finish(dbg);
    }

    close(fuzz_fd);
    unlink(filename);
    return 0;
}