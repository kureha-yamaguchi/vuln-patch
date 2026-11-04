/* Copyright 2021 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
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
 * H5 harness: drive dwarf_srcfiles -> _dwarf_read_line_table_header ->
 * operandmismatch along routes the reference harness does not take.
 *
 * Anchor: keep the reference byte-to-API mapping exactly (write (data,size)
 * to a temp file, dwarf_init_b, dwarf_next_cu_header_d, dwarf_siblingof_b,
 * then dwarf_srcfiles on the CU DIE).
 *
 * New route: before re-triggering dwarf_srcfiles on the top CU DIE, descend
 * into child DIEs via dwarf_child / dwarf_siblingof_b and call dwarf_srcfiles
 * on each child DIE too. dwarf_child, dwarf_tag and dwarf_offdie_b are public
 * entry points not used by the accepted harness set; driving dwarf_srcfiles
 * from child DIEs re-enters _dwarf_read_line_table_header along a different
 * DIE path (different di_cu_context resolution, fission addition lookup, etc).
 *
 * The opcode_base / standard_opcode_lengths bytes that control the H5
 * overread (opcode_base-1 == check_count; loop guard i > table_length) live
 * in the .debug_line section of the input file; the fuzzer owns them through
 * mutation of the seeded PoC, so we do not clamp them.
 */

static int do_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res;

    res = dwarf_srcfiles(die, &srcfiles, &count, errp);
    if (res != DW_DLV_OK) {
        return res;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    return DW_DLV_OK;
}

/* Walk children of 'parent', calling dwarf_srcfiles on each, bounded. */
static void walk_children_srcfiles(Dwarf_Debug dbg, Dwarf_Die parent,
    Dwarf_Bool is_info, int depth, int *budget, Dwarf_Error *errp)
{
    Dwarf_Die cur = 0;
    int res;

    if (depth > 6 || *budget <= 0) {
        return;
    }

    res = dwarf_child(parent, &cur, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
        return;
    }

    while (cur && *budget > 0) {
        Dwarf_Die sib = 0;
        Dwarf_Half tag = 0;

        --(*budget);

        /* new public entry point: dwarf_tag */
        if (dwarf_tag(cur, &tag, errp) == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }

        /* new route into the region: dwarf_srcfiles on a child DIE */
        if (do_srcfiles(dbg, cur, errp) == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }

        /* recurse into grandchildren */
        walk_children_srcfiles(dbg, cur, is_info, depth + 1, budget, errp);

        res = dwarf_siblingof_b(dbg, cur, is_info, &sib, errp);
        dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        cur = 0;
        if (res != DW_DLV_OK) {
            if (res == DW_DLV_ERROR && errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
            break;
        }
        cur = sib;
    }
    if (cur) {
        dwarf_dealloc(dbg, cur, DW_DLA_DIE);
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

    /* Same byte-to-API mapping as the reference harness: raw bytes to file. */
    sprintf(filename, "/tmp/libfuzzer_h5.%d", (int)getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, 1, size, fp);
    }
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            /* dbg may be unusable; free error without dbg */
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
        int cu_count = 0;
        static const Dwarf_Sig8 zerosignature;

        type_signature = zerosignature;

        /* Iterate CUs; drive srcfiles on each CU DIE and its descendants. */
        while (cu_count < 32) {
            Dwarf_Die cu_die = 0;
            int cres;

            ++cu_count;
            cres = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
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

            cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (cres != DW_DLV_OK) {
                if (cres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                continue;
            }

            /* NEW ROUTE: descend into children and call dwarf_srcfiles
               from child DIEs (dwarf_child / dwarf_tag used first). */
            {
                int budget = 128;
                walk_children_srcfiles(dbg, cu_die, is_info, 0,
                    &budget, errp);
            }

            /* ANCHOR: the reference mapping - dwarf_srcfiles on the CU DIE.
               This re-enters _dwarf_read_line_table_header / operandmismatch
               with the fuzzer-controlled opcode_base (H5). */
            if (do_srcfiles(dbg, cu_die, errp) == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }

            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        }
    }

    if (error) {
        dwarf_dealloc_error(dbg, error);
        error = 0;
    }
    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}