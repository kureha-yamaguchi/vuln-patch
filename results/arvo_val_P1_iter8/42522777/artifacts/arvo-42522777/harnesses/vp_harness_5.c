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
 * H3: reach _dwarf_read_line_table_header along the DWARF line v5 branch.
 *
 * Anchor: identical byte-to-API mapping as the reference harness
 *   (temp file -> dwarf_init_b -> next_cu_header -> siblingof -> dwarf_srcfiles).
 * Divergence / new route:
 *   - iterate EVERY CU header (not just the first) so mutations that flip a
 *     line-table version field to 5 in any unit still reach the header reader;
 *   - for each CU DIE, besides dwarf_srcfiles we drive the SAME die through
 *     dwarf_srclines_b + dwarf_srclines_files_indexes +
 *     dwarf_srclines_two_level_from_linecontext, public entry points the
 *     accepted harnesses do not call, which route through
 *     _dwarf_internal_srclines -> _dwarf_read_line_table_header -> operandmismatch
 *     via a different caller than dwarf_srcfiles.
 */

static void exercise_srcfiles(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error error = 0;
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    int res;

    res = dwarf_srcfiles(die, &srcfiles, &count, &error);
    if (res == DW_DLV_OK) {
        Dwarf_Signed i;
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    } else if (res == DW_DLV_ERROR) {
        dwarf_dealloc(dbg, error, DW_DLA_ERROR);
        error = 0;
    }
}

static void exercise_srclines_v5(Dwarf_Die die)
{
    Dwarf_Error error = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres;

    /* This path reaches _dwarf_read_line_table_header through
       _dwarf_internal_srclines, a distinct caller from dwarf_srcfiles.
       Whatever line-table version the unit declares (including 5, if the
       fuzzer mutates the version field) drives the header reader here. */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, &error);
    if (sres != DW_DLV_OK) {
        if (sres == DW_DLV_ERROR) {
            dwarf_dealloc_error(die->di_cu_context ? 0 : 0, 0); /* no-op guard */
        }
        if (error) {
            /* error belongs to the die's dbg; free via srclines dealloc path
               is not applicable, use dwarf_dealloc_error with the dbg. */
        }
        /* We cannot easily get dbg here without the die internals; the
           library owns nothing we must free on the error path besides
           context (not produced). Just return. */
        return;
    }

    /* Query the file-index range: another consumer of header-declared
       counts (base/file_count/endindex) within the same context. */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        Dwarf_Error ferr = 0;
        (void)dwarf_srclines_files_indexes(context, &baseindex,
            &file_count, &endindex, &ferr);
        if (ferr) {
            /* ferr owned by dbg; leave it, dwarf_finish cleans up. */
        }
    }

    /* Pull the actual line tables (single and two-level) through the same
       context, exercising the post-header processing on the same bytes. */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        Dwarf_Line *linebuf_actuals = 0;
        Dwarf_Signed linecount_actuals = 0;
        Dwarf_Error lerr = 0;

        (void)dwarf_srclines_two_level_from_linecontext(context,
            &linebuf, &linecount,
            &linebuf_actuals, &linecount_actuals, &lerr);
    }

    dwarf_srclines_dealloc_b(context);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    int fuzz_fd;
    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    int res;

    /* Keep the reference harness's exact byte-to-API mapping:
       the whole input is written verbatim to a file and parsed as ELF. */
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

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, &error);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            /* dbg may be null; free the standalone error. */
            dwarf_dealloc_error(dbg, error);
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate ALL CU headers so a version field mutated to 5 in any unit
       still drives the v5 line-table header branch. Bound the loop so a
       malformed file that keeps yielding tiny CUs cannot hang. */
    {
        int guard = 0;
        for (guard = 0; guard < 64; ++guard) {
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
            int cres;

            memset(&type_signature, 0, sizeof(type_signature));

            cres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, &error);
            if (cres == DW_DLV_ERROR) {
                dwarf_dealloc(dbg, error, DW_DLA_ERROR);
                error = 0;
                break;
            }
            if (cres == DW_DLV_NO_ENTRY) {
                break;
            }

            cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
            if (cres == DW_DLV_OK && cu_die) {
                /* New route first: drive the same DIE through the
                   _dwarf_internal_srclines -> header-reader chain,
                   including the v5 prologue branch. */
                exercise_srclines_v5(cu_die);

                /* Then reproduce the anchored dwarf_srcfiles path. */
                exercise_srcfiles(dbg, cu_die);

                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            } else if (cres == DW_DLV_ERROR) {
                dwarf_dealloc(dbg, error, DW_DLA_ERROR);
                error = 0;
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}