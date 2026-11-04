#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "dwarf.h"
#include "libdwarf.h"

/*
 * H1: drive _dwarf_internal_srclines (via dwarf_srclines_b) along the
 * line-table-header parse that reaches operandmismatch, but take a route
 * the accepted set does not:
 *   - walk the ENTIRE CU sibling chain (not just the first CU),
 *   - on each CU drive dwarf_srclines_b -> dwarf_srclines_files_indexes,
 *     which no accepted harness uses as a primary route,
 *   - add a consistency oracle on the returned file index range.
 * The .debug_line bytes, opcode_base and section size are owned by the
 * fuzzer; we never clamp them.
 */

static void check_one_die(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres;

    /* Route into _dwarf_read_line_table_header -> operandmismatch. */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
    if (sres != DW_DLV_OK) {
        if (sres == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
        return;
    }

    /* New route: file-index query on the parsed context. */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        int ires = dwarf_srclines_files_indexes(context, &baseindex,
            &file_count, &endindex, errp);
        if (ires == DW_DLV_OK) {
            /* Oracle: endindex should equal baseindex + file_count for any
               correct implementation; a mismatch means the file list and
               the reported index window disagree (a logic error the
               sanitizer would not catch). Guard against obviously negative
               counts which the API may legitimately return as "unknown". */
            if (file_count >= 0 && baseindex >= 0) {
                if (endindex != baseindex + file_count) {
                    fprintf(stderr,
                        "[oracle:srclines_indexes] base=%lld count=%lld "
                        "end=%lld (expected end=base+count)\n",
                        (long long)baseindex,
                        (long long)file_count,
                        (long long)endindex);
                    abort();
                }
            }
        } else if (ires == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }

    /* Also drive the two-level extraction path on the same context. */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        Dwarf_Line *linebuf_actuals = 0;
        Dwarf_Signed linecount_actuals = 0;
        Dwarf_Unsigned v2 = 0;
        Dwarf_Small tc2 = 0;
        int r2 = dwarf_srclines_two_level_from_linecontext(context,
            &linebuf, &linecount,
            &linebuf_actuals, &linecount_actuals, errp);
        (void)v2;
        (void)tc2;
        if (r2 == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }

    dwarf_srclines_dealloc_b(context);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp = 0;
    int fuzz_fd = -1;
    Dwarf_Debug dbg = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    int res;

    if (size == 0) {
        return 0;
    }

    sprintf(filename, "/tmp/libfuzzer_h1.%d", (int)getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    /* SAME bytes-to-API mapping as the reference harness: raw bytes to file. */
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
        if (res == DW_DLV_ERROR && error) {
            /* dbg not valid; free error directly where possible. */
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* NEW ROUTE: iterate across ALL CUs, not just the first. Each CU's
       DIE is driven through the srclines line-table-header parse, so the
       fuzzer can reach _dwarf_read_line_table_header / operandmismatch
       from any CU in the file, not only the first. */
    {
        Dwarf_Bool is_info = 0;
        int cu_iteration = 0;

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
            int cres;

            memset(&type_signature, 0, sizeof(type_signature));

            cres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (cres == DW_DLV_ERROR) {
                if (error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                break;
            }
            if (cres == DW_DLV_NO_ENTRY) {
                /* End of this info/types stream. */
                break;
            }

            cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (cres == DW_DLV_OK && cu_die) {
                check_one_die(dbg, cu_die, errp);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                cu_die = 0;
            } else if (cres == DW_DLV_ERROR) {
                if (error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
            }

            if (++cu_iteration > 64) {
                /* Bound work per input to keep exec/s high. */
                break;
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}