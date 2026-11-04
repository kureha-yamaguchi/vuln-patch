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

/* Drive the legacy (old-style) srclines path into the line-table-header
   reader region through a different public entry point than the accepted
   harnesses, which use dwarf_srclines_b exclusively. */
static void exercise_old_srclines(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error error = 0;
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed linecount = 0;
    int sres = 0;
    Dwarf_Signed i = 0;

    /* Legacy single-level interface -> _dwarf_internal_srclines ->
       _dwarf_read_line_table_header.  Different allocation/ownership
       bookkeeping than the new-style path. */
    sres = dwarf_srclines(die, &linebuf, &linecount, &error);
    if (sres == DW_DLV_OK) {
        for (i = 0; i < linecount; ++i) {
            Dwarf_Line line = linebuf[i];
            Dwarf_Bool ans = 0;
            Dwarf_Unsigned u = 0;
            char *linesrc = 0;

            dwarf_linebeginstatement(line, &ans, &error);
            dwarf_lineendsequence(line, &ans, &error);
            dwarf_lineno(line, &u, &error);
            dwarf_line_srcfileno(line, &u, &error);
            dwarf_lineoff_b(line, &u, &error);
            if (dwarf_linesrc(line, &linesrc, &error) == DW_DLV_OK) {
                dwarf_dealloc(dbg, linesrc, DW_DLA_STRING);
            }
        }
        /* Legacy dealloc path (not dwarf_srclines_dealloc_b). */
        dwarf_srclines_dealloc(dbg, linebuf, linecount);
    } else if (sres == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, error);
        error = 0;
    }

    /* Also exercise dwarf_srcfiles on the same die, another entry into
       file-name-table parsing in the same region. */
    {
        char **srcfiles = 0;
        Dwarf_Signed count = 0;
        int r = dwarf_srcfiles(die, &srcfiles, &count, &error);
        if (r == DW_DLV_OK) {
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        } else if (r == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    }

    /* Now take the anchored new-style path as well, after the legacy one,
       re-entering the header reader for the SAME die/context. */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        int r = dwarf_srclines_b(die, &version, &table_count, &context,
            &error);
        if (r == DW_DLV_OK) {
            Dwarf_Line *lb = 0;
            Dwarf_Signed cnt = 0;
            if (dwarf_srclines_from_linecontext(context, &lb, &cnt,
                    &error) != DW_DLV_OK) {
                /* error already stored in context or returned */
            }
            dwarf_srclines_dealloc_b(context);
        } else if (r == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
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
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg,
        errp);
    if (res != DW_DLV_OK) {
        if (dbg) {
            dwarf_finish(dbg);
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate over ALL CUs (both is_info=0 and is_info=1), driving each
       first CU DIE through the legacy srclines route.  The accepted
       harnesses only touch the first CU. */
    int pass = 0;
    for (pass = 0; pass < 2; ++pass) {
        Dwarf_Bool is_info = (pass == 0) ? 1 : 0;
        int guard = 0;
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
            int r = 0;

            memset(&type_signature, 0, sizeof(type_signature));

            r = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
                &version_stamp, &abbrev_offset, &address_size,
                &length_size, &extension_size, &type_signature,
                &typeoffset, &next_cu_header_offset, &header_cu_type,
                errp);
            if (r != DW_DLV_OK) {
                break;
            }

            r = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (r == DW_DLV_OK && cu_die) {
                exercise_old_srclines(dbg, cu_die);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            }

            if (++guard > 4096) {
                break;
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}