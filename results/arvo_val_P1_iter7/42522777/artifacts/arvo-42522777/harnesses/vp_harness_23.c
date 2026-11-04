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
 * H3 route exploration for dwarf_read_line_table_header / operandmismatch.
 *
 * New route into the region: instead of driving the single first-CU
 * dwarf_srcfiles path the reference harness uses, this harness loops over
 * ALL CU headers (dwarf_next_cu_header_d repeatedly), and for each CU drives
 * the line-table header reader through a different public combination:
 *   dwarf_srclines_b -> dwarf_srclines_files_indexes
 * and then cross-checks against dwarf_srcfiles with a metamorphic oracle.
 *
 * The oracle: for a given CU DIE, the number of source files returned by
 * dwarf_srcfiles must agree with the file index range reported by
 * dwarf_srclines_files_indexes on the line context for the same DIE
 * (endindex - baseindex). Any correct implementation reads the same file
 * table, so these two public views must agree. A disagreement is a real
 * defect (e.g. an unbounded header read that populates one view but not the
 * other), reported via the oracle even if ASan does not fire.
 */

static int g_inited = 0;

static void quiet_cb(void *u, const char *d) { (void)u; (void)d; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h3.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    /* Keep the reference harness byte-to-API mapping EXACTLY:
       the whole (data,size) becomes the ELF object file. */
    if (size) {
        fwrite(data, size, 1, fp);
    }
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    (void)g_inited;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res != DW_DLV_OK) {
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Register a printf callback so any print-path output is quiet/fast. */
    dwarf_register_printf_callback(dbg, quiet_cb);

    /* Loop over ALL CU headers rather than only the first one.
       This is a different call sequence/route into the line-table reader. */
    Dwarf_Bool is_info = 1;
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

        memset(&type_signature, 0, sizeof(type_signature));

        if (++cu_guard > 64) {
            break;
        }

        res = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
        if (res == DW_DLV_NO_ENTRY) {
            break;
        }
        if (res != DW_DLV_OK) {
            break;
        }

        res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (res != DW_DLV_OK) {
            /* must still consume remaining CU headers in the loop */
            continue;
        }

        /* ---- Route A: drive the line-table header reader through
           dwarf_srclines_b and the NOT-yet-exercised-in-this-combo
           dwarf_srclines_files_indexes public entry. ---- */
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context line_context = 0;
        Dwarf_Signed files_endindex = -1;
        Dwarf_Signed files_baseindex = -1;
        Dwarf_Signed files_count = -1;
        int have_idx = 0;

        int sres = dwarf_srclines_b(cu_die, &version, &table_count,
            &line_context, errp);
        if (sres == DW_DLV_OK && line_context) {
            int ir = dwarf_srclines_files_indexes(line_context,
                &files_baseindex, &files_count, &files_endindex, errp);
            if (ir == DW_DLV_OK) {
                have_idx = 1;
            }
            dwarf_srclines_dealloc_b(line_context);
            line_context = 0;
        }

        /* ---- Route B: drive dwarf_srcfiles on the same CU DIE. ---- */
        Dwarf_Signed srccount = -1;
        char **srcfiles = 0;
        int have_src = 0;
        int fres = dwarf_srcfiles(cu_die, &srcfiles, &srccount, errp);
        if (fres == DW_DLV_OK) {
            have_src = 1;
        }

        /* ---- Metamorphic oracle ----
           Both public views read the SAME line-table file list. The number
           of files reported by dwarf_srcfiles must match the file index
           span reported by dwarf_srclines_files_indexes
           (endindex - baseindex). Compare only when BOTH succeeded and the
           index span is well-formed, so we never report on an input the
           library rejected. */
        if (have_src && have_idx &&
            files_baseindex >= 0 && files_endindex >= files_baseindex) {
            Dwarf_Signed span = files_endindex - files_baseindex;
            if (span != srccount) {
                fprintf(stderr,
                    "[oracle:srcfiles_vs_fileindexes] "
                    "dwarf_srcfiles count=%lld but files_indexes span=%lld "
                    "(base=%lld end=%lld count=%lld version=%llu)\n",
                    (long long)srccount, (long long)span,
                    (long long)files_baseindex,
                    (long long)files_endindex,
                    (long long)files_count,
                    (unsigned long long)version);
                abort();
            }
        }

        /* Clean up srcfiles result. */
        if (have_src && srcfiles) {
            Dwarf_Signed i;
            for (i = 0; i < srccount; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        }

        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}