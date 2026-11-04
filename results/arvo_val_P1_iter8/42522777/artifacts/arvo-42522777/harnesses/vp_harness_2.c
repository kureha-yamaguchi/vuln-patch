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

/* Drive dwarf_srcfiles (PoC path, reaching _dwarf_read_line_table_header /
   operandmismatch) exactly as the reference harness does, then explore the
   sibling route dwarf_srclines_b -> _dwarf_internal_srclines ->
   _dwarf_read_line_table_header on the SAME die (H2/H5). */

static int do_srcfiles(Dwarf_Debug dbg, Dwarf_Die somedie, Dwarf_Error *error) {
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = dwarf_srcfiles(somedie, &srcfiles, &count, error);
    if (res != DW_DLV_OK) {
        return res;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    return DW_DLV_OK;
}

/* Sibling path into the same header reader through a different caller. */
static void do_srclines(Dwarf_Die somedie, Dwarf_Error *error) {
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres = dwarf_srclines_b(somedie, &version, &table_count,
        &context, error);
    if (sres != DW_DLV_OK) {
        return;
    }
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed count = 0;
        int lres = dwarf_srclines_from_linecontext(context, &linebuf,
            &count, error);
        (void)lres;
        /* files-indexes probe exercises line_context file-entry state */
        {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed filecount = 0;
            Dwarf_Signed endindex = 0;
            dwarf_srclines_files_indexes(context, &baseindex,
                &filecount, &endindex, error);
        }
    }
    dwarf_srclines_dealloc_b(context);
}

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
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd != -1) {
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
            int cres = 0;
            static const Dwarf_Sig8 zerosignature;

            type_signature = zerosignature;

            /* Iterate CUs; each may carry its own DW_AT_stmt_list / line
               prologue, giving the fuzzer multiple shots at the header reader. */
            while ((cres = dwarf_next_cu_header_d(
                        dbg, is_info, &cu_header_length, &version_stamp,
                        &abbrev_offset, &address_size, &length_size,
                        &extension_size, &type_signature, &typeoffset,
                        &next_cu_header_offset, &header_cu_type, errp))
                    == DW_DLV_OK) {
                Dwarf_Die cu_die = 0;
                int sres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (sres == DW_DLV_OK && cu_die) {
                    /* Primary PoC route. */
                    do_srcfiles(dbg, cu_die, errp);
                    /* Sibling route into the same header reader (H2/H5). */
                    do_srclines(cu_die, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (cu_die) {
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                }
            }
        }
    }

    free(errp);
    if (dbg) {
        dwarf_finish(dbg);
    }
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}