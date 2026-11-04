/* Copyright 2021 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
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

/* H10: dwarf_srcfiles reached through ALL DIEs across ALL CU headers,
   the way print_one_die_section walks the section — a route the
   reference harness (which only takes the first sibling of the first CU)
   does not take. Each DW_AT_stmt_list offset/prologue a sibling or child
   DIE carries is fed to _dwarf_read_line_table_header and then
   operandmismatch; a fix only applied along the single-CU/first-DIE
   srcfiles path would leave the multi-CU/multi-DIE walk overflowing. */

static void walk_die_tree(Dwarf_Debug dbg, Dwarf_Die in_die,
    Dwarf_Bool is_info, int depth)
{
    Dwarf_Die cur_die = in_die;
    Dwarf_Error err = 0;
    Dwarf_Error *errp = &err;

    if (depth > 64) {
        return;
    }
    for (;;) {
        Dwarf_Die child = 0;
        Dwarf_Die sib_die = 0;
        int res = 0;

        /* Drive dwarf_srcfiles on THIS die (not just the first). */
        {
            Dwarf_Signed count = 0;
            char **srcfiles = 0;
            Dwarf_Error serr = 0;
            int sres = dwarf_srcfiles(cur_die, &srcfiles, &count, &serr);
            if (sres == DW_DLV_OK) {
                Dwarf_Signed i = 0;
                for (i = 0; i < count; ++i) {
                    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                }
                dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
            } else if (sres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, serr);
                serr = 0;
            }
        }

        /* Descend into children (nested DIEs may carry stmt_list too). */
        err = 0;
        res = dwarf_child(cur_die, &child, errp);
        if (res == DW_DLV_OK && child) {
            walk_die_tree(dbg, child, is_info, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }

        /* Advance to the next sibling at this level. */
        err = 0;
        res = dwarf_siblingof_b(dbg, cur_die, is_info, &sib_die, errp);
        if (cur_die != in_die) {
            dwarf_dealloc(dbg, cur_die, DW_DLA_DIE);
        }
        cur_die = 0;
        if (res == DW_DLV_OK && sib_die) {
            cur_die = sib_die;
            continue;
        }
        if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }
        break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    FILE *fp = 0;
    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = &error;

    /* Keep the reference harness's byte-to-API mapping for the PoC:
       the raw (data,size) bytes become the ELF object file verbatim. */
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

    error = 0;
    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        /* Correct ownership: an error object from init must be freed
           with dwarf_dealloc_error(NULL,...), never raw free(). */
        if (res == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(NULL, error);
            error = 0;
        }
        if (dbg) {
            dwarf_finish(dbg);
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate over EVERY CU header, both the .debug_info and
       .debug_types trees, and walk every DIE in each — the full-section
       traversal print_one_die_section performs, unlike the reference
       harness which stops at the first CU's first sibling. */
    {
        Dwarf_Bool is_info = 0;
        int pass = 0;
        for (pass = 0; pass < 2; ++pass) {
            is_info = (pass == 0) ? 1 : 0;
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
                int cres = 0;

                memset(&type_signature, 0, sizeof(type_signature));
                error = 0;
                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset, &next_cu_header_offset,
                    &header_cu_type, errp);
                if (cres == DW_DLV_NO_ENTRY) {
                    break;
                }
                if (cres == DW_DLV_ERROR) {
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                    break;
                }

                error = 0;
                cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (cres == DW_DLV_OK && cu_die) {
                    walk_die_tree(dbg, cu_die, is_info, 0);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (cres == DW_DLV_ERROR) {
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                }
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}