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
 * H5 route: reach operandmismatch via dwarf_srcfiles, but open a NEW route by
 * additionally driving the parsed CU DIE through dwarf_srclines_files_indexes
 * (a public entry point no accepted harness exercises) and applying a
 * cross-API consistency ORACLE: the number of source files reported by
 * dwarf_srcfiles must agree with the file-index span reported by
 * dwarf_srclines_files_indexes for the same CU. Any correct implementation
 * builds both from the same line-table header; a disagreement that is not a
 * crash still signals a defect the sanitizer cannot see.
 *
 * Byte-to-API mapping for the PoC is kept identical to the reference harness:
 * (data,size) is written verbatim to a temp file and opened with dwarf_init_b.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, size, 1, fp);
    }
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate CUs so that mutated inputs with multiple CUs also reach the
       line-table header reader more than once. */
    for (;;) {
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

        memset(&type_signature, 0, sizeof(type_signature));

        res = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
        if (res == DW_DLV_ERROR) {
            if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
            break;
        }
        if (res == DW_DLV_NO_ENTRY) {
            break;
        }

        res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (res != DW_DLV_OK) {
            if (res == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
            continue;
        }

        /* ---- NEW ROUTE #1: build a line context for this CU and query the
           public dwarf_srclines_files_indexes entry point. This reaches
           _dwarf_read_line_table_header / operandmismatch through the
           srclines interface and records the file-index span. ---- */
        Dwarf_Signed idx_baseindex = -1;
        Dwarf_Signed idx_filecount = -1;
        Dwarf_Signed idx_endindex = -1;
        int have_index_counts = 0;
        {
            Dwarf_Unsigned sl_version = 0;
            Dwarf_Small sl_table_count = 0;
            Dwarf_Line_Context sl_context = 0;
            int sres = dwarf_srclines_b(cu_die, &sl_version,
                &sl_table_count, &sl_context, errp);
            if (sres == DW_DLV_OK && sl_context) {
                int ires = dwarf_srclines_files_indexes(sl_context,
                    &idx_baseindex, &idx_filecount, &idx_endindex, errp);
                if (ires == DW_DLV_OK) {
                    have_index_counts = 1;
                } else if (ires == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                dwarf_srclines_dealloc_b(sl_context);
                sl_context = 0;
            } else if (sres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }

        /* ---- Anchor: reach operandmismatch via dwarf_srcfiles exactly as the
           reference harness does. On the vulnerable build the PoC overreads
           here; on a fixed build execution continues to the oracle below. ---- */
        {
            Dwarf_Signed count = 0;
            char **srcfiles = 0;
            int fres = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
            if (fres == DW_DLV_OK) {
                /* ---- ORACLE: cross-API agreement.
                   dwarf_srclines_files_indexes reports [baseindex, endindex)
                   as the valid file-index range; its filecount must be
                   endindex - baseindex, and dwarf_srcfiles' count must equal
                   that filecount for the same CU (both derive from the same
                   line-table header). A mismatch that is not itself a crash is
                   still a real defect in the header accounting. ---- */
                if (have_index_counts) {
                    Dwarf_Signed span = idx_endindex - idx_baseindex;
                    if (span != idx_filecount) {
                        fprintf(stderr,
                            "[oracle:idxspan] endindex-baseindex=%lld "
                            "!= filecount=%lld\n",
                            (long long)span, (long long)idx_filecount);
                        fflush(stderr);
                        abort();
                    }
                    if (count != idx_filecount) {
                        fprintf(stderr,
                            "[oracle:srcfiles] dwarf_srcfiles count=%lld "
                            "!= srclines filecount=%lld\n",
                            (long long)count, (long long)idx_filecount);
                        fflush(stderr);
                        abort();
                    }
                }

                {
                    Dwarf_Signed i = 0;
                    for (i = 0; i < count; ++i) {
                        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                    }
                    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
                }
            } else if (fres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }

        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        cu_die = 0;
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