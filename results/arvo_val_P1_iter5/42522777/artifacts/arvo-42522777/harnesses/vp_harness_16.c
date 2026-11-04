/* OSS-Fuzz libFuzzer harness: variant-analysis for operandmismatch root cause.
   H4: reach dwarf_srcfiles via alternate DW_AT_stmt_list forms and additional
   DIE traversal routes, keeping the reference harness byte-to-API mapping. */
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

/* Drive dwarf_srcfiles on a DIE and free its results, exactly like the
   reference examplee() does. */
static void try_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp) {
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = dwarf_srcfiles(die, &srcfiles, &count, errp);
    if (res != DW_DLV_OK) {
        return;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
}

/* Additional route into the line-table reader: drive the srclines family and
   query file indexes, which re-enters _dwarf_read_line_table_header /
   operandmismatch via a different public entry than dwarf_srcfiles. */
static void try_srclines(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp) {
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
        (void)dwarf_srclines_files_indexes(context, &baseindex,
            &file_count, &endindex, errp);
    }
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        int lres = dwarf_srclines_from_linecontext(context, &linebuf,
            &linecount, errp);
        (void)lres;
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
    /* Keep the reference byte-to-API mapping EXACTLY: raw bytes become the
       ELF file consumed by dwarf_init_b. No prefix, no re-encode. */
    fwrite(data, size, 1, fp);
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

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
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
        int cres = 0;
        static const Dwarf_Sig8 zerosignature;
        int cu_loops = 0;

        type_signature = zerosignature;

        /* Walk CUs so alternate stmt_list forms in later CUs are exercised. */
        while (cu_loops < 8) {
            Dwarf_Die cu_die = 0;
            cres = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (cres != DW_DLV_OK) {
                break;
            }
            ++cu_loops;

            if (dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp)
                == DW_DLV_OK) {
                /* ANCHOR: same call the reference/examplee makes with the
                   same bytes, driving dwarf_srcfiles -> line table reader. */
                try_srcfiles(dbg, cu_die, errp);

                /* NEW ROUTE: drive the same parsed CU through the srclines
                   family and file-index query - different public entry into
                   _dwarf_read_line_table_header / operandmismatch. */
                try_srclines(dbg, cu_die, errp);

                /* NEW ROUTE: descend into child DIEs and re-run srcfiles on
                   each, so CUs whose DW_AT_stmt_list sits on a child DIE with
                   DW_FORM_addr / DW_FORM_data8 reach the offset-resolution
                   branches in dwarf_srcfiles too. */
                {
                    Dwarf_Die child = 0;
                    int chres = dwarf_child(cu_die, &child, errp);
                    int child_loops = 0;
                    while (chres == DW_DLV_OK && child && child_loops < 16) {
                        Dwarf_Die next = 0;
                        try_srcfiles(dbg, child, errp);
                        chres = dwarf_siblingof_b(dbg, child, is_info,
                            &next, errp);
                        dwarf_dealloc(dbg, child, DW_DLA_DIE);
                        child = next;
                        ++child_loops;
                    }
                    if (child) {
                        dwarf_dealloc(dbg, child, DW_DLA_DIE);
                    }
                }

                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            }
        }
    }

    free(errp);
    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}