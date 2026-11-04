/* OSS-Fuzz variant-analysis harness for H2:
   reach _dwarf_read_line_table_header / operandmismatch via the
   public srclines API (dwarf_srclines_b) instead of dwarf_srcfiles.

   The PoC is a whole ELF file; we keep the reference harness's
   bytes->API mapping (write the bytes to a file, dwarf_init_b on the
   fd), so the recorded PoC remains a valid seed. We then diverge by
   driving the parsed DIE into the srclines family, which flows through
   _dwarf_internal_srclines -> _dwarf_read_line_table_header ->
   operandmismatch with the same unvalidated standard-opcode counts.
*/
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

/* Drive one DIE through the srclines public API so the line-table
   header parser (and operandmismatch) runs. */
static void drive_srclines(Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed count = 0;
    Dwarf_Line *linebuf_actuals = 0;
    Dwarf_Signed count_actuals = 0;
    int sres;

    /* Primary route: dwarf_srclines_b -> _dwarf_internal_srclines
       -> _dwarf_read_line_table_header -> operandmismatch. */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
    if (sres != DW_DLV_OK) {
        return;
    }

    /* Pull the line records out (single-level). */
    sres = dwarf_srclines_from_linecontext(context, &linebuf, &count, errp);
    if (sres == DW_DLV_OK) {
        Dwarf_Signed i;
        for (i = 0; i < count; ++i) {
            Dwarf_Unsigned lineno = 0;
            Dwarf_Addr addr = 0;
            char *fname = 0;
            dwarf_lineno(linebuf[i], &lineno, errp);
            dwarf_lineaddr(linebuf[i], &addr, errp);
            dwarf_linesrc(linebuf[i], &fname, errp);
            if (fname) {
                dwarf_dealloc(0, fname, DW_DLA_STRING);
            }
        }
    }

    /* Two-level view exercises the actuals path of the same parse. */
    sres = dwarf_srclines_two_level_from_linecontext(context,
        &linebuf, &count,
        &linebuf_actuals, &count_actuals, errp);
    (void)sres;

    /* Also exercise the file-index query over the same context. */
    {
        Dwarf_Signed baseindex = 0, filecount = 0, endindex = 0;
        dwarf_srclines_files_indexes(context, &baseindex,
            &filecount, &endindex, errp);
    }

    dwarf_srclines_dealloc_b(context);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;

    if (size == 0) {
        return 0;
    }

    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, 1, size, fp);
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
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

    /* Walk CU headers; for each, grab the first-level DIE and drive
       srclines. Iterating a few CUs lets mutated inputs reach the
       line-table parser from more than one unit. */
    {
        Dwarf_Bool is_info = 1;
        int cu = 0;
        for (cu = 0; cu < 8; ++cu) {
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
            int nres;

            memset(&type_signature, 0, sizeof(type_signature));

            nres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, errp);
            if (nres == DW_DLV_NO_ENTRY) {
                break;
            }
            if (nres != DW_DLV_OK) {
                break;
            }

            nres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (nres == DW_DLV_OK && cu_die) {
                drive_srclines(cu_die, errp);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}