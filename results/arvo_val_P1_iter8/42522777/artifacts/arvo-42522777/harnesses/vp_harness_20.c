/* H10: dwarf_srcfiles via full DIE/CU traversal (new route into the region).
   Preserves the reference harness byte-to-API mapping: raw bytes -> file ->
   dwarf_init_b(fd). Explores by recursing over child/sibling DIEs and over
   all CUs, calling dwarf_srcfiles on each DIE, which the reference harness
   never does. */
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

static void try_srcfiles(Dwarf_Debug dbg, Dwarf_Die die) {
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Error lerr = 0;
    int res = dwarf_srcfiles(die, &srcfiles, &count, &lerr);
    if (res == DW_DLV_OK) {
        Dwarf_Signed i = 0;
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    } else if (res == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, lerr);
    }
}

/* Recurse over a DIE tree, calling dwarf_srcfiles on every DIE we reach.
   This drives the same parsed bytes through dwarf_srcfiles from DIEs that
   the reference harness (which only touches the first CU-die) never visits:
   children carrying their own DW_AT_stmt_list and sibling DIEs. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die in_die, Dwarf_Bool is_info,
    int depth) {
    Dwarf_Die cur = in_die;
    int guard = 0;

    if (depth > 24) {
        return;
    }
    for (;;) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        Dwarf_Error werr = 0;
        int cres = 0;

        /* The anchored call: reach the line-table reader region through
           dwarf_srcfiles on this DIE. */
        try_srcfiles(dbg, cur);

        cres = dwarf_child(cur, &child, &werr);
        if (cres == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (cres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, werr);
            werr = 0;
        }

        cres = dwarf_siblingof_b(dbg, cur, is_info, &sib, &werr);
        if (cur != in_die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (cres != DW_DLV_OK || !sib) {
            if (cres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, werr);
            }
            break;
        }
        cur = sib;
        if (++guard > 4096) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
            break;
        }
    }
}

static void iterate_cus(Dwarf_Debug dbg, Dwarf_Bool is_info) {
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
        int res = 0;

        memset(&type_signature, 0, sizeof(type_signature));

        res = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, &cerr);
        if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, cerr);
            return;
        }
        if (res != DW_DLV_OK) {
            /* DW_DLV_NO_ENTRY: all CUs consumed. */
            return;
        }

        res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &cerr);
        if (res == DW_DLV_OK && cu_die) {
            /* Drive dwarf_srcfiles across every CU and every DIE in each CU,
               not just the first CU's first DIE as the reference harness does.
               Each CU's DW_AT_stmt_list / prologue is fuzzer-owned, so this
               exercises the whole-section bound assumption (H10) from many
               line_offset values the reference path never reaches. */
            walk_dies(dbg, cu_die, is_info, 0);
            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, cerr);
        }

        if (++cu_guard > 4096) {
            return;
        }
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

    /* Same byte-to-API mapping as the reference harness: raw bytes written to
       a file, opened, handed to dwarf_init_b. No prefix consumed, no
       re-encoding, so the recorded PoC remains a valid seed. */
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
        &error);
    if (res == DW_DLV_OK) {
        /* Explore both the .debug_info and .debug_types CU sets. The
           reference harness only looks at is_info == 0 ; the .debug_types
           pass is a distinct traversal route into dwarf_srcfiles. */
        iterate_cus(dbg, /*is_info=*/0);
        iterate_cus(dbg, /*is_info=*/1);
        dwarf_finish(dbg);
    } else if (res == DW_DLV_ERROR) {
        /* dbg not fully constructed; free the error if one was produced. */
        if (error) {
            free(error);
        }
    }

    close(fuzz_fd);
    unlink(filename);
    return 0;
}