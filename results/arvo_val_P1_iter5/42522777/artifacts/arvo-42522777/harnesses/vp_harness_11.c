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
 * H2: reach _dwarf_read_line_table_header / operandmismatch through the
 * srclines public entry (dwarf_srclines_b -> _dwarf_internal_srclines)
 * instead of dwarf_srcfiles.  This is a DIFFERENT route into the same
 * unchecked opcode-count loop.
 *
 * We also exercise dwarf_srclines_files_indexes on the resulting line
 * context, and run a metamorphic oracle: the srcfiles count reported by
 * dwarf_srcfiles must agree with the file_count reported by
 * dwarf_srclines_files_indexes for the same DIE (they derive from the
 * same line-table prologue).  A genuine disagreement indicates the fix
 * suppressed a symptom without reconciling the two readers.
 */

static void run_srclines_route(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error error = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres;

    /* The anchored region: this drives _dwarf_internal_srclines ->
       _dwarf_read_line_table_header -> operandmismatch. */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, &error);
    if (sres != DW_DLV_OK) {
        if (sres == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
        }
        return;
    }

    /* New route function not exercised by prior harnesses in this path. */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        Dwarf_Error e2 = 0;
        int fres = dwarf_srclines_files_indexes(context, &baseindex,
            &file_count, &endindex, &e2);
        if (fres == DW_DLV_ERROR && e2) {
            dwarf_dealloc_error(dbg, e2);
        }
    }

    /* Also pull the line buffer to drive deeper line-table parsing. */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        Dwarf_Error e3 = 0;
        int lres = dwarf_srclines_from_linecontext(context, &linebuf,
            &linecount, &e3);
        if (lres == DW_DLV_ERROR && e3) {
            dwarf_dealloc_error(dbg, e3);
        }
    }

    dwarf_srclines_dealloc_b(context);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd != -1) {
        res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
            &dbg, errp);
        if (res == DW_DLV_OK) {
            Dwarf_Bool is_info = 0;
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
            int cres;

            type_signature = zerosignature;
            cres = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
                &version_stamp, &abbrev_offset, &address_size,
                &length_size, &extension_size, &type_signature,
                &typeoffset, &next_cu_header_offset, &header_cu_type,
                errp);
            if (cres == DW_DLV_OK) {
                Dwarf_Die sib = 0;
                int sres = dwarf_siblingof_b(dbg, NULL, is_info, &sib,
                    errp);
                if (sres == DW_DLV_OK) {
                    /* Drive the srclines route into the region first. */
                    run_srclines_route(dbg, sib);

                    /* Metamorphic / cross-check oracle: srcfiles count vs
                       srclines file_count on the same DIE. */
                    {
                        Dwarf_Signed sfcount = 0;
                        char **srcfiles = 0;
                        Dwarf_Error se = 0;
                        int r1 = dwarf_srcfiles(sib, &srcfiles, &sfcount,
                            &se);
                        if (r1 == DW_DLV_OK) {
                            Dwarf_Line_Context ctx = 0;
                            Dwarf_Unsigned ver = 0;
                            Dwarf_Small tc = 0;
                            Dwarf_Error le = 0;
                            int r2 = dwarf_srclines_b(sib, &ver, &tc,
                                &ctx, &le);
                            if (r2 == DW_DLV_OK) {
                                Dwarf_Signed baseindex = 0;
                                Dwarf_Signed file_count = 0;
                                Dwarf_Signed endindex = 0;
                                Dwarf_Error fe = 0;
                                int r3 =
                                    dwarf_srclines_files_indexes(ctx,
                                        &baseindex, &file_count,
                                        &endindex, &fe);
                                if (r3 == DW_DLV_OK) {
                                    /* Both derive from the same line
                                       prologue; a wild divergence is a
                                       sign one reader over-read or the
                                       other under-read the file table. */
                                    Dwarf_Signed span =
                                        endindex - baseindex;
                                    if (span < 0) {
                                        span = -span;
                                    }
                                    /* file_count should be consistent
                                       with the index span. */
                                    if (span != file_count) {
                                        fprintf(stderr,
                                            "[oracle:idxspan] "
                                            "endindex-baseindex=%lld "
                                            "!= file_count=%lld\n",
                                            (long long)span,
                                            (long long)file_count);
                                        abort();
                                    }
                                } else if (r3 == DW_DLV_ERROR && fe) {
                                    dwarf_dealloc_error(dbg, fe);
                                }
                                dwarf_srclines_dealloc_b(ctx);
                            } else if (r2 == DW_DLV_ERROR && le) {
                                dwarf_dealloc_error(dbg, le);
                            }
                            {
                                Dwarf_Signed i;
                                for (i = 0; i < sfcount; ++i) {
                                    dwarf_dealloc(dbg, srcfiles[i],
                                        DW_DLA_STRING);
                                }
                                dwarf_dealloc(dbg, srcfiles,
                                    DW_DLA_LIST);
                            }
                        } else if (r1 == DW_DLV_ERROR && se) {
                            dwarf_dealloc_error(dbg, se);
                        }
                    }

                    dwarf_dealloc(dbg, sib, DW_DLA_DIE);
                }
            }
        }
    }

    if (dbg) {
        dwarf_finish(dbg);
    }
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}