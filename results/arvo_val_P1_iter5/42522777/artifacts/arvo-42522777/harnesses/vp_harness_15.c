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
 * H4: reach dwarf_srcfiles / _dwarf_read_line_table_header / operandmismatch
 * via alternate routes and alternate DW_AT_stmt_list offset-resolution
 * branches.
 *
 * New route (not used by accepted harnesses): dwarf_offdie_b to obtain a DIE
 * from a fuzzer-controlled offset, dwarf_child to descend to child DIEs, and
 * dwarf_srcfiles on child DIEs as well as the CU DIE.  Each call makes
 * dwarf_srcfiles trust its DW_AT_stmt_list (whatever form the fuzzer mutated
 * it to: DW_FORM_addr, DW_FORM_data8, DW_FORM_data4, DW_FORM_sec_offset) and
 * feeds the resulting offset into the unchecked line-table parse.
 *
 * The whole file is the fuzzer-owned payload (same bytes-to-API mapping as the
 * reference harness: data written verbatim to a file, dwarf_init_b over it),
 * so libFuzzer's mutations freely vary the stmt_list form and offset fields,
 * the .debug_line header fields, and the ELF section sizes.
 */

static void try_srcfiles_on_die(Dwarf_Debug dbg, Dwarf_Die somedie,
    Dwarf_Error *error)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = 0;

    res = dwarf_srcfiles(somedie, &srcfiles, &count, error);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error && *error) {
            dwarf_dealloc_error(dbg, *error);
            *error = 0;
        }
        return;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
}

/* Descend into children and run dwarf_srcfiles on each, then recurse one
   level via siblings.  Keeps per-input work bounded. */
static void walk_children(Dwarf_Debug dbg, Dwarf_Die parent,
    Dwarf_Bool is_info, Dwarf_Error *error, int depth)
{
    Dwarf_Die child = 0;
    int res = 0;
    int guard = 0;

    if (depth > 4) {
        return;
    }
    res = dwarf_child(parent, &child, error);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error && *error) {
            dwarf_dealloc_error(dbg, *error);
            *error = 0;
        }
        return;
    }
    while (child && guard < 64) {
        Dwarf_Die sib = 0;
        int sres = 0;

        try_srcfiles_on_die(dbg, child, error);
        walk_children(dbg, child, is_info, error, depth + 1);

        sres = dwarf_siblingof_b(dbg, child, is_info, &sib, error);
        dwarf_dealloc(dbg, child, DW_DLA_DIE);
        child = 0;
        if (sres != DW_DLV_OK) {
            if (sres == DW_DLV_ERROR && error && *error) {
                dwarf_dealloc_error(dbg, *error);
                *error = 0;
            }
            break;
        }
        child = sib;
        ++guard;
    }
    if (child) {
        dwarf_dealloc(dbg, child, DW_DLA_DIE);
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
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;

    if (size < 64) {
        return 0;
    }

    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    /* Same bytes-to-API mapping as the reference harness: raw bytes, no
       re-encoding, no length prefix.  The fuzzer owns the ELF, the CU's
       DW_AT_stmt_list form/offset, the .debug_line header and section sizes. */
    fwrite(data, 1, size, fp);
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            /* dbg may be NULL here; dwarf_dealloc_error tolerates NULL dbg. */
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    {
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
        int cures = 0;
        int cu_guard = 0;
        static const Dwarf_Sig8 zerosignature;

        type_signature = zerosignature;

        /* Walk multiple CUs so different CU line-table headers are exercised. */
        while (cu_guard < 8) {
            Dwarf_Die cu_die = 0;
            int sres = 0;

            cures = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (cures != DW_DLV_OK) {
                if (cures == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                break;
            }

            sres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (sres == DW_DLV_OK && cu_die) {
                /* Anchor: the PoC's own call on the CU DIE. */
                try_srcfiles_on_die(dbg, cu_die, errp);

                /* New route: descend into child DIEs and run dwarf_srcfiles on
                   each one, so stmt_list forms carried by nested DIEs feed the
                   line-table parse along a path the reference target never
                   exercises. */
                walk_children(dbg, cu_die, is_info, errp, 0);

                /* New route #2: resolve a fuzzer-controlled offset into a DIE
                   via dwarf_offdie_b and run dwarf_srcfiles on it.  This reaches
                   dwarf_srcfiles with a DIE the generic driver never constructs,
                   and the fuzzer owns the offset bytes. */
                {
                    Dwarf_Off offval = 0;
                    /* Carve a byte offset from the fuzz payload tail. */
                    offval = (Dwarf_Off)data[size - 1]
                        | ((Dwarf_Off)data[size - 2] << 8)
                        | ((Dwarf_Off)data[size - 3] << 16)
                        | ((Dwarf_Off)data[size - 4] << 24);
                    /* Keep it within the file range so dwarf_offdie_b has a
                       chance of resolving into a real DIE. */
                    if (size) {
                        offval = offval % (Dwarf_Off)size;
                    }
                    {
                        Dwarf_Die offdie = 0;
                        int ores = dwarf_offdie_b(dbg, offval, is_info,
                            &offdie, errp);
                        if (ores == DW_DLV_OK && offdie) {
                            try_srcfiles_on_die(dbg, offdie, errp);
                            dwarf_dealloc(dbg, offdie, DW_DLA_DIE);
                        } else if (ores == DW_DLV_ERROR && error) {
                            dwarf_dealloc_error(dbg, error);
                            error = 0;
                        }
                    }
                }

                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            } else if (sres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }

            ++cu_guard;
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}