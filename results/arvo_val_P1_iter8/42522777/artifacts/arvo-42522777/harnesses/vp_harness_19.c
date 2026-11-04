#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>

#include "dwarf.h"
#include "libdwarf.h"

/*
 * H10: dwarf_srcfiles, "multiple CUs/DIEs" route.
 *
 * The accepted harnesses call dwarf_srcfiles only on the FIRST CU's first
 * sibling DIE.  print_one_die_section (a route-in listed for this region)
 * reaches dwarf_srcfiles while walking EVERY DIE of EVERY CU.  This harness
 * emulates that: it iterates all CU headers, and for each CU it descends into
 * children (dwarf_child) and walks the whole sibling chain, invoking
 * dwarf_srcfiles on each DIE.
 *
 * That drives the same untrusted .debug_line prologue reader
 * (_dwarf_read_line_table_header -> operandmismatch) through a different
 * entry path: a DW_AT_stmt_list carried by a non-first CU or by a nested
 * child DIE, each with its own fuzzer-owned line_offset / standard_opcode_count.
 * A fix applied only to the first-DIE path would be left unhardened here.
 */

/* Bound the walk so we stay fast and cannot loop forever on cyclic/degenerate
   sibling chains in a malformed object. */
#define MAX_DIES_PER_CU   256
#define MAX_CUS           64
#define MAX_DEPTH         8

static void try_srcfiles(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Error err = 0;
    int res;

    res = dwarf_srcfiles(die, &srcfiles, &count, &err);
    if (res == DW_DLV_OK) {
        Dwarf_Signed i;
        for (i = 0; i < count; ++i) {
            if (srcfiles[i]) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
        }
        if (srcfiles) {
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        }
    } else if (res == DW_DLV_ERROR) {
        if (err) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }
    }
}

/* Recursively walk a DIE and its siblings/children, calling dwarf_srcfiles
   on each.  We own every DIE we create here and must dealloc it. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die in_die,
    Dwarf_Bool is_info, int depth)
{
    Dwarf_Die cur = in_die;
    int sib_count = 0;

    if (depth > MAX_DEPTH) {
        return;
    }

    while (cur && sib_count < MAX_DIES_PER_CU) {
        Dwarf_Die child = 0;
        Dwarf_Die sibling = 0;
        Dwarf_Error err = 0;
        int cres;

        /* The actual region entry point, on THIS die. */
        try_srcfiles(dbg, cur);

        /* Descend into children (new route vs. first-DIE-only harnesses). */
        cres = dwarf_child(cur, &child, &err);
        if (cres == DW_DLV_ERROR) {
            if (err) { dwarf_dealloc_error(dbg, err); err = 0; }
            child = 0;
        } else if (cres == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
            child = 0;
        }

        /* Advance to next sibling. */
        cres = dwarf_siblingof_b(dbg, cur, is_info, &sibling, &err);

        /* Free the die we just finished with, unless it is the caller-owned
           entry die (depth 0's first die is owned by the caller). */
        if (cur != in_die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }

        if (cres == DW_DLV_ERROR) {
            if (err) { dwarf_dealloc_error(dbg, err); err = 0; }
            break;
        }
        if (cres != DW_DLV_OK || !sibling) {
            break;
        }
        cur = sibling;
        sib_count++;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp = 0;
    int fuzz_fd = -1;
    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    int res;
    int cu_count = 0;

    if (size == 0) {
        return 0;
    }

    /* Keep the reference harness's bytes->API mapping: the PoC is an ELF
       object file written to disk verbatim and opened by dwarf_init_b. */
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_srcf.%d", (int)getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, 1, size, fp);
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd < 0) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, &error);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            /* dbg may be unset; dealloc via NULL-safe path. */
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate over ALL CUs (both is_info and the .debug_types-ish view),
       descending into children of each -- not just the first CU's first die.
       This is the H10 "multiple CUs/DIEs" route into dwarf_srcfiles. */
    {
        Dwarf_Bool is_info = 1; /* .debug_info CUs */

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
            int nres;

            memset(&type_signature, 0, sizeof(type_signature));

            nres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, &error);

            if (nres == DW_DLV_ERROR) {
                if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
                break;
            }
            if (nres == DW_DLV_NO_ENTRY) {
                /* End of this unit list. */
                break;
            }

            /* Fetch the CU's top DIE and walk it + children + siblings. */
            nres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
            if (nres == DW_DLV_OK && cu_die) {
                walk_dies(dbg, cu_die, is_info, 0);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                cu_die = 0;
            } else if (nres == DW_DLV_ERROR) {
                if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
            }

            if (++cu_count >= MAX_CUS) {
                break;
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}