/* OSS-Fuzz harness: route into operandmismatch via _dwarf_internal_srclines
   (dwarf_srclines_b), a caller distinct from dwarf_srcfiles. Keeps the
   reference harness's exact byte-to-API mapping so the recorded PoC still
   reaches the touched region, then explores the sibling line-table entry
   points. */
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

/* Drive dwarf_srcfiles exactly as the reference harness does (anchor). */
static int run_srcfiles(Dwarf_Debug dbg, Dwarf_Die somedie, Dwarf_Error *error) {
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = 0;

    res = dwarf_srcfiles(somedie, &srcfiles, &count, error);
    if (res != DW_DLV_OK) {
        return res;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    return DW_DLV_OK;
}

/* NEW ROUTE: dwarf_srclines_b -> _dwarf_internal_srclines ->
   _dwarf_read_line_table_header -> operandmismatch. This caller is NOT
   exercised by any accepted harness (they only reach the region via
   dwarf_srcfiles / dwarf_print_lines / dwarf_check_lineheader_b). The same
   unbounded opcode_base-1 read is performed here through a different field
   layout driver and different error-handling / cleanup path. Also pull the
   two-level line table variant which uses the actuals buffer. */
static void run_srclines(Dwarf_Die somedie, Dwarf_Error *error) {
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed linecount = 0;
    int sres = 0;

    sres = dwarf_srclines_b(somedie, &version, &table_count, &context, error);
    if (sres != DW_DLV_OK) {
        return;
    }

    /* Pull the single-level linebuf out of the context. */
    sres = dwarf_srclines_from_linecontext(context, &linebuf, &linecount, error);
    if (sres == DW_DLV_OK) {
        Dwarf_Signed i = 0;
        for (i = 0; i < linecount; ++i) {
            Dwarf_Unsigned lno = 0;
            Dwarf_Addr addr = 0;
            dwarf_lineno(linebuf[i], &lno, error);
            dwarf_lineaddr(linebuf[i], &addr, error);
        }
    }

    /* Also exercise the two-level (actuals) variant. */
    {
        Dwarf_Line *actbuf = 0;
        Dwarf_Signed actcount = 0;
        Dwarf_Line *logbuf = 0;
        Dwarf_Signed logcount = 0;
        dwarf_srclines_two_level_from_linecontext(
            context, &logbuf, &logcount, &actbuf, &actcount, error);
    }

    /* Also touch the files-indexes accessor which walks the same
       line_context file table built from the possibly-overread header. */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        dwarf_srclines_files_indexes(context, &baseindex, &file_count,
            &endindex, error);
    }

    dwarf_srclines_dealloc_b(context);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    /* SAME byte-to-API mapping as the reference harness: whole input written
       verbatim as the ELF object, no prefix consumed, no re-encoding. */
    fwrite(data, size, 1, fp);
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
        int cres = 0;
        static const Dwarf_Sig8 zerosignature;

        type_signature = zerosignature;

        /* Walk CUs (both is_info flavours) so a DWARF5 CU carrying a
           DW_AT_stmt_list into a version=5 line table is picked up whether it
           lives in .debug_info or .debug_types. */
        for (is_info = 1; is_info >= 0; --is_info) {
            while ((cres = dwarf_next_cu_header_d(
                        dbg, is_info, &cu_header_length, &version_stamp,
                        &abbrev_offset, &address_size, &length_size,
                        &extension_size, &type_signature, &typeoffset,
                        &next_cu_header_offset, &header_cu_type, errp))
                   == DW_DLV_OK) {
                Dwarf_Die sib = 0;
                int sres = dwarf_siblingof_b(dbg, NULL, is_info, &sib, errp);
                if (sres == DW_DLV_OK) {
                    cu_die = sib;

                    /* NEW ROUTE first: drive the line table through the
                       srclines family (_dwarf_internal_srclines). On the fixed
                       build this runs to completion and the fuzzer continues
                       exploring from here. */
                    run_srclines(cu_die, errp);
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }

                    /* ANCHOR: reproduce the recorded path exactly. */
                    run_srcfiles(dbg, cu_die, errp);
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }

                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                    cu_die = 0;
                }
                if (error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
            }
            if (error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }
    } else {
        if (error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}