/* H6 variant harness: reach dwarf_srcfiles / _dwarf_read_line_table_header /
   operandmismatch via the under-sized .debug_line section allocated by
   elf_load_nolibelf_section, driving the same PoC bytes but exploring the
   region through DIE child/sibling traversal across multiple CUs -- a route
   the reference harness (which only calls dwarf_srcfiles on the first top CU
   sibling) never takes. The byte-to-API mapping for the anchor is kept
   identical to the reference harness so the recorded PoC remains a valid seed.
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

/* Anchor: exactly the reference harness's dwarf_srcfiles usage. */
static int anchor_srcfiles(Dwarf_Debug dbg, Dwarf_Die somedie,
    Dwarf_Error *error)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = 0;

    res = dwarf_srcfiles(somedie, &srcfiles, &count, error);
    if (res != DW_DLV_OK) {
        return res;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    return DW_DLV_OK;
}

/* New route: recurse into the DIE tree, calling dwarf_srcfiles on child and
   nested sibling DIEs. Each DIE may carry its own DW_AT_stmt_list offset into
   the (possibly under-sized) .debug_line section, so each call re-enters
   _dwarf_read_line_table_header / operandmismatch with differently-carved
   line_offset arithmetic -- a path not exercised by the accepted set. */
static void explore_die_tree(Dwarf_Debug dbg, Dwarf_Die in_die,
    Dwarf_Bool is_info, int depth)
{
    Dwarf_Die cur = in_die;
    Dwarf_Error lerr = 0;

    if (depth > 24) {
        return;
    }
    while (cur) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int cres = 0;
        int sres = 0;

        /* The actual new work: run the line-table reader for THIS die. */
        anchor_srcfiles(dbg, cur, &lerr);
        if (lerr) {
            dwarf_dealloc_error(dbg, lerr);
            lerr = 0;
        }

        cres = dwarf_child(cur, &child, &lerr);
        if (lerr) {
            dwarf_dealloc_error(dbg, lerr);
            lerr = 0;
        }
        if (cres == DW_DLV_OK && child) {
            explore_die_tree(dbg, child, is_info, depth + 1);
        }

        sres = dwarf_siblingof_b(dbg, cur, is_info, &sib, &lerr);
        if (lerr) {
            dwarf_dealloc_error(dbg, lerr);
            lerr = 0;
        }
        /* Do not dealloc the caller-supplied in_die; dealloc only the DIEs we
           advanced to ourselves. */
        if (cur != in_die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (sres == DW_DLV_OK && sib) {
            cur = sib;
            continue;
        }
        break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res == DW_DLV_OK) {
        Dwarf_Bool is_info = 0;
        int cu_number = 0;

        /* Walk every CU; the reference harness looks at only the first one.
           Each CU's first sibling DIE is the anchor site; deeper DIEs are the
           new route. */
        for (; cu_number < 64; ++cu_number) {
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
            int nres = 0;
            Dwarf_Die cu_die = 0;
            static const Dwarf_Sig8 zerosignature;

            type_signature = zerosignature;
            nres = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
                &version_stamp, &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (nres == DW_DLV_NO_ENTRY) {
                /* exhausted .debug_info; try .debug_types once. */
                if (is_info) {
                    is_info = 0;
                    continue;
                }
                break;
            }
            if (nres != DW_DLV_OK) {
                break;
            }

            nres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (nres == DW_DLV_OK && cu_die) {
                /* ANCHOR FIRST: identical to reference harness mapping. */
                Dwarf_Error aerr = 0;
                anchor_srcfiles(dbg, cu_die, &aerr);
                if (aerr) {
                    dwarf_dealloc_error(dbg, aerr);
                }

                /* NEW ROUTE: drive the same bytes deeper through the DIE
                   tree, re-entering the line-table reader per DIE. */
                explore_die_tree(dbg, cu_die, is_info, 0);

                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            }
        }
        dwarf_finish(dbg);
    }

    close(fuzz_fd);
    unlink(filename);
    return 0;
}