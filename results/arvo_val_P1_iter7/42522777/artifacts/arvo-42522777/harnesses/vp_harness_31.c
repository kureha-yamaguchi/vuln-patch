/* H5 harness: drive operandmismatch via dwarf_srcfiles across all CUs,
   plus open a new route through dwarf_get_macro_details / dwarf_get_macro_context.
   Keeps the reference harness's byte-to-API mapping exactly (whole input -> temp
   file -> dwarf_init_b). */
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

/* Drive dwarf_srcfiles on a CU DIE (the anchored call reaching operandmismatch),
   same shape as the reference harness's examplee(). */
static void do_srcfiles(Dwarf_Debug dbg, Dwarf_Die somedie, Dwarf_Error *error) {
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = dwarf_srcfiles(somedie, &srcfiles, &count, error);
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

/* New route into the same region: the macro APIs internally reach dwarf_srcfiles
   / the line-table header read on the CU DIE. These entry points (as an ordering
   through this harness) are not exercised by the accepted set in combination with
   multi-CU srcfiles. */
static void do_macro_routes(Dwarf_Debug dbg, Dwarf_Die cu_die, Dwarf_Error *error) {
    /* Old .debug_macinfo route: dwarf_get_macro_details re-enters line header
       parsing for the CU. */
    {
        Dwarf_Unsigned mac_offset = 0;
        Dwarf_Unsigned max_count = 0;
        Dwarf_Signed entry_count = 0;
        Dwarf_Macro_Details *details = 0;
        int mres = dwarf_get_macro_details(dbg, mac_offset, max_count,
            &entry_count, &details, error);
        if (mres == DW_DLV_OK) {
            if (details) {
                dwarf_dealloc(dbg, details, DW_DLA_STRING);
            }
        } else if (mres == DW_DLV_ERROR && error && *error) {
            dwarf_dealloc_error(dbg, *error);
            *error = 0;
        }
    }

    /* DWARF5 / GNU .debug_macro route: dwarf_get_macro_context calls
       dwarf_srcfiles internally (_dwarf_internal_macro_context). */
    {
        Dwarf_Unsigned mversion = 0;
        Dwarf_Macro_Context mcontext = 0;
        Dwarf_Unsigned mac_unit_offset = 0;
        Dwarf_Unsigned number_of_ops = 0;
        Dwarf_Unsigned ops_total_byte_len = 0;
        int cres = dwarf_get_macro_context(cu_die, &mversion, &mcontext,
            &mac_unit_offset, &number_of_ops, &ops_total_byte_len, error);
        if (cres == DW_DLV_OK) {
            if (mcontext) {
                dwarf_dealloc_macro_context(mcontext);
            }
        } else if (cres == DW_DLV_ERROR && error && *error) {
            dwarf_dealloc_error(dbg, *error);
            *error = 0;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    /* EXACT reference mapping: whole input written verbatim. */
    fwrite(data, size, 1, fp);
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            /* dbg may be unusable; free via no-dbg path. */
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        if (dbg) {
            dwarf_finish(dbg);
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate over ALL CUs (not just the first like the reference harness),
       driving dwarf_srcfiles + macro routes into operandmismatch from each CU's
       own line table. Mutations of the PoC that produce a large opcode_base with
       a long non-truncated opcode-length array land in the H5 site. */
    {
        Dwarf_Bool is_info = 0;
        int cu_count = 0;
        for (cu_count = 0; cu_count < 64; ++cu_count) {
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

            cres = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (cres != DW_DLV_OK) {
                if (cres == DW_DLV_ERROR && error) {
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

            /* Anchored call: reaches operandmismatch via the line-table header
               read (H5 site: opcode_base-1 == check_count, loop guard '>'). */
            do_srcfiles(dbg, cu_die, errp);

            /* New routes into the same region through the macro APIs. */
            do_macro_routes(dbg, cu_die, errp);

            /* Second invocation of dwarf_srcfiles on the same CU DIE:
               re-entrant use of the header reader on an already-parsed context. */
            do_srcfiles(dbg, cu_die, errp);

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