/* H3: drive a DWARF line-table version-5 prologue through the
   _dwarf_read_line_table_header -> operandmismatch region.

   Anchor: this harness keeps the reference target's bytes-to-API mapping
   exactly (write (data,size) to a temp file, dwarf_init_b on an fd), so
   the recorded PoC remains a valid seed. It then diverges by driving the
   CU die through a NEW public entry point not used by any accepted harness:
   dwarf_srclines_b -> dwarf_srclines_from_linecontext ->
   dwarf_srclines_files_indexes, and additionally dwarf_srclines_two_level_
   from_linecontext, before the anchored dwarf_srcfiles call. These reach
   _dwarf_read_line_table_header via _dwarf_internal_srclines rather than
   via dwarf_srcfiles, which is the distinct unhardened v5 path for H3.

   The fuzzer owns the standard_opcode_count / opcode_base / version bytes
   inside the mutated ELF, so a v5 prologue with an inflated opcode count
   overruns the .debug_line buffer in operandmismatch along this alternate
   caller chain. */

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

/* New route: exercise the srclines interface (and its files-indexes and
   two-level sub-queries) against the same CU die. These are callers /
   consumers of _dwarf_read_line_table_header that no accepted harness
   drives, and they funnel an untrusted v5 standard_opcode_count into
   operandmismatch via _dwarf_internal_srclines. */
static void drive_srclines(Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres = 0;

    sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
    if (sres != DW_DLV_OK) {
        return;
    }

    /* Single-level line buffer. */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        int lres = dwarf_srclines_from_linecontext(context, &linebuf,
            &linecount, errp);
        (void)lres;
    }

    /* Files-index query reads header-derived file counts from the same
       v5 line context. */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        int fres = dwarf_srclines_files_indexes(context, &baseindex,
            &file_count, &endindex, errp);
        (void)fres;
    }

    /* Two-level query drives the same header reader through the actuals
       table path. */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        Dwarf_Line *linebuf_actuals = 0;
        Dwarf_Signed linecount_actuals = 0;
        int tres = dwarf_srclines_two_level_from_linecontext(context,
            &linebuf, &linecount,
            &linebuf_actuals, &linecount_actuals, errp);
        (void)tres;
    }

    dwarf_srclines_dealloc_b(context);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.h3.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, size, 1, fp);
    }
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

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

        type_signature = zerosignature;

        /* Walk CU headers so the v5-mutated PoC can land a line-bearing
           CU at any index, not just the first. */
        int guard = 0;
        for (guard = 0; guard < 8; ++guard) {
            int cres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, errp);
            if (cres != DW_DLV_OK) {
                break;
            }

            cu_die = 0;
            int sres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (sres == DW_DLV_OK && cu_die) {
                /* NEW ROUTE first: drive srclines sub-queries through the
                   _dwarf_internal_srclines caller chain into the v5 header
                   reader before the anchored dwarf_srcfiles call. */
                drive_srclines(cu_die, errp);

                /* ANCHOR: the recorded-PoC call path. */
                {
                    Dwarf_Signed count = 0;
                    char **srcfiles = 0;
                    int fres = dwarf_srcfiles(cu_die, &srcfiles, &count,
                        errp);
                    if (fres == DW_DLV_OK) {
                        Dwarf_Signed i = 0;
                        for (i = 0; i < count; ++i) {
                            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                        }
                        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
                    }
                }

                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}