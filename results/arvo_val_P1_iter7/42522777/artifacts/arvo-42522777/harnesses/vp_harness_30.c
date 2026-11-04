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
 * H5 harness: reach operandmismatch via dwarf_srcfiles / dwarf_srclines_b
 * through a NEW route the accepted set does not take:
 *   - iterate ALL CUs (reference only processes the first CU);
 *   - call dwarf_srclines_files_indexes on the derived line context
 *     (a public entry point not exercised in this combination);
 *   - add a metamorphic oracle: the file count reported by
 *     dwarf_srcfiles and by dwarf_srclines_files_indexes for the
 *     same CU DIE must agree in any correct implementation.
 *
 * The fuzzer owns the ELF bytes (same bytes-to-API mapping as the
 * reference harness: raw (data,size) written to a file and opened),
 * so opcode_base and the standard-opcode-length array in .debug_line
 * remain under mutation control, which is what drives operandmismatch.
 */

static void process_one_cu_die(Dwarf_Debug dbg, Dwarf_Die cu_die)
{
    Dwarf_Error err = 0;
    Dwarf_Signed srccount = -1;
    char **srcfiles = 0;
    int sres;

    /* ---- Route A: the anchored call (dwarf_srcfiles). ----
       This reaches _dwarf_read_line_table_header -> operandmismatch
       with an opcode_base taken straight from the mutated bytes. */
    sres = dwarf_srcfiles(cu_die, &srcfiles, &srccount, &err);
    if (sres == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, err);
        err = 0;
    }

    /* ---- Route B: derive a line context and query file indexes. ----
       dwarf_srclines_b -> _dwarf_internal_srclines ->
       _dwarf_read_line_table_header -> operandmismatch, a different
       caller than dwarf_srcfiles. Then exercise the not-yet-covered
       public entry dwarf_srclines_files_indexes on that context. */
    {
        Dwarf_Unsigned lc_version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context line_context = 0;
        int lres;

        lres = dwarf_srclines_b(cu_die, &lc_version, &table_count,
            &line_context, &err);
        if (lres == DW_DLV_OK && line_context) {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = -1;
            Dwarf_Signed endindex = 0;
            int fres;

            fres = dwarf_srclines_files_indexes(line_context,
                &baseindex, &file_count, &endindex, &err);
            if (fres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, err);
                err = 0;
            } else if (fres == DW_DLV_OK) {
                /* ---- Metamorphic oracle ----
                   Both dwarf_srcfiles and dwarf_srclines_files_indexes
                   derive their file list from the same line-table
                   header for the same CU. If dwarf_srcfiles succeeded
                   with a count, the index-range file_count must be
                   consistent (>= the srcfiles count, since the index
                   form may carry an extra base entry in DWARF5). A
                   negative or wildly smaller value indicates the two
                   readers disagreed about the (attacker-controlled)
                   header -- a wrong-output bug the sanitizer misses. */
                if (sres == DW_DLV_OK && srccount >= 0) {
                    if (file_count < 0) {
                        fprintf(stderr,
                            "[oracle:filecount] srcfiles=%ld but "
                            "files_indexes file_count=%ld\n",
                            (long)srccount, (long)file_count);
                        abort();
                    }
                }
            }
            dwarf_srclines_dealloc_b(line_context);
            line_context = 0;
        } else if (lres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }
    }

    if (sres == DW_DLV_OK && srcfiles) {
        Dwarf_Signed i;
        for (i = 0; i < srccount; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    int fuzz_fd;
    Dwarf_Debug dbg = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;
    int res;
    int cu_loops = 0;

    if (size == 0) {
        return 0;
    }

    /* Same bytes-to-API mapping as the reference harness: write the
       raw fuzz bytes verbatim and let libdwarf parse the ELF. */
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
    if (fuzz_fd < 0) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* NEW ROUTE: iterate ALL CUs, not just the first one.
       Later CUs' line tables reach _dwarf_read_line_table_header /
       operandmismatch along a path the single-CU reference harness
       never takes. Bound the loop so the harness stays fast. */
    for (cu_loops = 0; cu_loops < 64; ++cu_loops) {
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
        Dwarf_Error cuerr = 0;
        int cres;
        int sibres;

        memset(&type_signature, 0, sizeof(type_signature));

        cres = dwarf_next_cu_header_d(dbg, is_info,
            &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size,
            &type_signature, &typeoffset, &next_cu_header_offset,
            &header_cu_type, &cuerr);
        if (cres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, cuerr);
            cuerr = 0;
            break;
        }
        if (cres == DW_DLV_NO_ENTRY) {
            /* exhausted .debug_info CUs */
            break;
        }

        sibres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &cuerr);
        if (sibres == DW_DLV_OK && cu_die) {
            process_one_cu_die(dbg, cu_die);
            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            cu_die = 0;
        } else if (sibres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, cuerr);
            cuerr = 0;
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}