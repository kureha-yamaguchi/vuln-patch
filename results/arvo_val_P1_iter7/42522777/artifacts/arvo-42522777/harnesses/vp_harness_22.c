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
 * H3: drive _dwarf_read_line_table_header through the public API via a
 * DWARF5 line table, reaching operandmismatch along the DWARF5 branch.
 *
 * ANCHOR: the reference harness writes (data,size) verbatim to a temp
 * file and opens it with dwarf_init_b, then walks the first CU with
 * dwarf_next_cu_header_d / dwarf_siblingof_b and calls dwarf_srcfiles on
 * the CU die. We keep that exact mapping so the recorded PoC remains a
 * valid seed.
 *
 * EXPLORE: we additionally drive the same CU die through
 * dwarf_srclines_b (-> _dwarf_internal_srclines -> same header read) and
 * through the file-index accessor, exercising routes the reference
 * harness's dwarf_srcfiles-first path does not take before the anchored
 * crash. The fuzzer's mutations of the PoC drive the DWARF5 version/
 * opcode_base fields.
 */

static void run_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = dwarf_srcfiles(die, &srcfiles, &count, errp);
    if (res == DW_DLV_OK) {
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    }
}

static void run_srclines(Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
    if (sres != DW_DLV_OK) {
        return;
    }
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        dwarf_srclines_files_indexes(context, &baseindex, &file_count,
            &endindex, errp);
    }
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed count = 0;
        dwarf_srclines_from_linecontext(context, &linebuf, &count, errp);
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
    /* SAME byte-to-API mapping as the reference harness: raw bytes. */
    fwrite(data, size, 1, fp);
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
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
            int cres = 0;

            type_signature = zerosignature;
            cres = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (cres == DW_DLV_OK) {
                cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (cres == DW_DLV_OK) {
                    /* EXPLORE first: drive the same CU through the
                       srclines path (_dwarf_internal_srclines) which
                       re-reads the line header along a different caller
                       of _dwarf_read_line_table_header. */
                    run_srclines(cu_die, errp);
                    /* ANCHOR: reproduce the PoC path. */
                    run_srcfiles(dbg, cu_die, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                }
            }
        }
    }

    if (error) {
        dwarf_dealloc_error(dbg, error);
    }
    dwarf_finish(dbg);
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}