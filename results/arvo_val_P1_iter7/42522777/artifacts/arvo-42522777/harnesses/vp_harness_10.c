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
 * H7 / distinct-route harness.
 *
 * Anchor: keep the reference harness byte-to-API mapping exactly
 *   (file -> dwarf_init_b -> dwarf_next_cu_header_d -> dwarf_siblingof_b).
 *
 * New route into the line-table-header region:
 *   Drive the SAME parsed CU DIE through dwarf_get_macro_details()
 *   (the old .debug_macinfo public entry point, H7) BEFORE touching the
 *   dwarf_srcfiles anchor. The macinfo path re-enters line-table / file
 *   name handling for the CU and is a public entry point no accepted
 *   harness calls.
 *
 * It also exercises dwarf_srclines_comp_dir and a cross-call oracle on
 * dwarf_srcfiles (idempotence of the returned file count), which is a
 * relation true of any correct implementation.
 */

static int drive_macinfo(Dwarf_Debug dbg, Dwarf_Die cu_die, Dwarf_Error *errp)
{
    Dwarf_Unsigned entry_count = 0;
    Dwarf_Macro_Details *details = 0;
    Dwarf_Unsigned max = 0;
    Dwarf_Signed smax = 0;
    int res = 0;

    /*  Walk .debug_macinfo from offset 0 for this object.
        This is a public entry point (dwarf_get_macro_details) that
        re-enters CU/line-table handling and is not covered by the
        existing harness set. */
    res = dwarf_get_macro_details(dbg,
        /* offset */ 0,
        /* maximum_count */ 0,
        &entry_count,
        &details,
        errp);
    if (res == DW_DLV_OK && details) {
        dwarf_dealloc(dbg, details, DW_DLA_STRING);
    }
    (void)max;
    (void)smax;
    (void)cu_die;
    return res;
}

static void drive_srcfiles_oracle(Dwarf_Debug dbg, Dwarf_Die cu_die,
    Dwarf_Error *errp)
{
    Dwarf_Signed count1 = 0;
    Dwarf_Signed count2 = 0;
    char **srcfiles1 = 0;
    char **srcfiles2 = 0;
    Dwarf_Signed i = 0;
    int r1 = 0;
    int r2 = 0;

    /*  First call: the anchored path that reaches the line-table header
        reader (and operandmismatch). */
    r1 = dwarf_srcfiles(cu_die, &srcfiles1, &count1, errp);

    /*  Second call on the same DIE: a correct implementation must be
        idempotent with respect to the returned file count. */
    r2 = dwarf_srcfiles(cu_die, &srcfiles2, &count2, errp);

    if (r1 == DW_DLV_OK && r2 == DW_DLV_OK) {
        if (count1 != count2) {
            fprintf(stderr,
                "[oracle:srcfiles_count_unstable] %lld != %lld\n",
                (long long)count1, (long long)count2);
            abort();
        }
    }

    if (r1 == DW_DLV_OK && srcfiles1) {
        for (i = 0; i < count1; ++i) {
            dwarf_dealloc(dbg, srcfiles1[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles1, DW_DLA_LIST);
    }
    if (r2 == DW_DLV_OK && srcfiles2) {
        for (i = 0; i < count2; ++i) {
            dwarf_dealloc(dbg, srcfiles2[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles2, DW_DLA_LIST);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp = 0;
    int fuzz_fd = -1;
    Dwarf_Debug dbg = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    if (size == 0) {
        return 0;
    }

    /*  Same byte-to-API mapping as the reference harness: the raw
        (data,size) buffer becomes the ELF object file verbatim. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res == DW_DLV_OK) {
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
        Dwarf_Die cu_die = 0;
        static const Dwarf_Sig8 zerosignature;
        int cres = 0;

        type_signature = zerosignature;
        cres = dwarf_next_cu_header_d(dbg, is_info,
            &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size,
            &type_signature, &typeoffset, &next_cu_header_offset,
            &header_cu_type, errp);
        if (cres == DW_DLV_OK) {
            cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (cres == DW_DLV_OK && cu_die) {
                /*  NEW ROUTE FIRST: macinfo public entry point, driven
                    with the same parsed state, before the anchor. On the
                    fixed build (where the anchor no longer crashes) the
                    fuzzer explores onward from here. */
                drive_macinfo(dbg, cu_die, errp);

                /*  Another public entry no accepted harness calls:
                    the comp-dir query over a line context. */
                {
                    Dwarf_Unsigned lversion = 0;
                    Dwarf_Small ltable_count = 0;
                    Dwarf_Line_Context lcontext = 0;
                    int sres = dwarf_srclines_b(cu_die, &lversion,
                        &ltable_count, &lcontext, errp);
                    if (sres == DW_DLV_OK && lcontext) {
                        const char *cdir = 0;
                        dwarf_srclines_comp_dir(lcontext, &cdir, errp);
                        dwarf_srclines_dealloc_b(lcontext);
                    }
                }

                /*  ANCHOR: reaches _dwarf_read_line_table_header /
                    operandmismatch, with the idempotence oracle. */
                drive_srcfiles_oracle(dbg, cu_die, errp);

                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            }
        }
    }

    if (errp && error) {
        dwarf_dealloc_error(dbg, error);
    }
    dwarf_finish(dbg);
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}