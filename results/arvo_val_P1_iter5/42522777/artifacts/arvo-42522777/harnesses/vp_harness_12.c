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
 * H3 harness: reach _dwarf_read_line_table_header / operandmismatch along a
 * path the reference harness does NOT take.
 *
 * The reference target processes only the FIRST CU and drives it through
 * dwarf_srcfiles / dwarf_srclines_b.  This harness instead:
 *   - walks EVERY CU in the object (re-entrant use of the line reader),
 *   - for each CU drives the line context through
 *     dwarf_srclines_two_level_from_linecontext and the public helpers
 *     dwarf_srclines_comp_dir / dwarf_srclines_files_indexes / line queries,
 *   - and probes dwarf_srcfiles too, so a mutated CU whose .debug_line unit
 *     carries an EXPERIMENTAL_LINE_TABLES_VERSION (or v4/v5) prologue reaches
 *     _dwarf_read_line_table_header -> operandmismatch via a distinct caller
 *     chain than the anchored PoC path.
 *
 * The fuzzer owns the whole ELF (same bytes->API mapping as the reference:
 * (data,size) is written verbatim to a file and opened with dwarf_init_b).
 * No field is clamped; mutations of the PoC drive version / opcode-table /
 * operand-count fields freely.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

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
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = &error;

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
        dwarf_finish(dbg);
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    Dwarf_Bool is_info = 1;
    int cu_guard = 0;

    /* Walk EVERY CU (reference harness stops at the first). */
    while (cu_guard++ < 64) {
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

        cres = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
        if (cres == DW_DLV_NO_ENTRY) {
            break;
        }
        if (cres != DW_DLV_OK) {
            if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
            break;
        }

        cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (cres != DW_DLV_OK) {
            if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
            continue;
        }

        /*
         * Route A (new, not in the covered set's primary flow for every CU):
         * drive the line context two-level reader, which calls
         * _dwarf_read_line_table_header for this CU's .debug_line unit.
         */
        {
            Dwarf_Unsigned version = 0;
            Dwarf_Small table_count = 0;
            Dwarf_Line_Context lc = 0;
            int sres;

            sres = dwarf_srclines_b(cu_die, &version, &table_count, &lc, errp);
            if (sres == DW_DLV_OK && lc) {
                Dwarf_Line *linebuf = 0;
                Dwarf_Signed linecount = 0;
                Dwarf_Line *linebuf_actuals = 0;
                Dwarf_Signed linecount_actuals = 0;
                Dwarf_Unsigned v2 = 0;
                Dwarf_Small tc_a = 0;
                Dwarf_Small tc_b = 0;
                int tres;

                /* Public two-level reader: drives the experimental/two-level
                   table branch distinct from the srcfiles path. */
                tres = dwarf_srclines_two_level_from_linecontext(
                    lc, &linebuf, &linecount,
                    &linebuf_actuals, &linecount_actuals, errp);
                if (tres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error); error = 0;
                }

                (void)v2; (void)tc_a; (void)tc_b;

                /* Public helper not called by the covered set's main flow:
                   comp dir query over the line context. */
                {
                    const char *compdir = 0;
                    int dres = dwarf_srclines_comp_dir(lc, &compdir, errp);
                    if (dres == DW_DLV_ERROR && error) {
                        dwarf_dealloc_error(dbg, error); error = 0;
                    }
                }

                /* Public index query over the same context. */
                {
                    Dwarf_Signed baseindex = 0;
                    Dwarf_Signed file_count = 0;
                    Dwarf_Signed endindex = 0;
                    int ires = dwarf_srclines_files_indexes(
                        lc, &baseindex, &file_count, &endindex, errp);
                    if (ires == DW_DLV_ERROR && error) {
                        dwarf_dealloc_error(dbg, error); error = 0;
                    }
                }

                dwarf_srclines_dealloc_b(lc);
                lc = 0;
            } else if (sres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error); error = 0;
            }
        }

        /*
         * Route B: the anchored srcfiles path for this CU as well, so the
         * recorded PoC still reaches operandmismatch, but now it is reached
         * for *every* CU the fuzzer manages to construct, letting a mutated
         * second/third CU carry an experimental-version line unit.
         */
        {
            char **srcfiles = 0;
            Dwarf_Signed count = 0;
            int fres = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
            if (fres == DW_DLV_OK) {
                Dwarf_Signed i;
                for (i = 0; i < count; ++i) {
                    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                }
                dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
            } else if (fres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error); error = 0;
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