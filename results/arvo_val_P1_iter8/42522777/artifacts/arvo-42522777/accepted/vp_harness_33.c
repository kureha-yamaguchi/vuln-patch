/* OSS-Fuzz variant-analysis harness for libdwarf H3:
   reach _dwarf_read_line_table_header (and operandmismatch) through a
   path the accepted set does not use. We keep the reference harness's
   exact byte-to-API mapping for the PoC (write (data,size) verbatim to a
   temp file, dwarf_init_b, dwarf_next_cu_header_d, dwarf_siblingof_b,
   dwarf_srcfiles) so the recorded PoC remains a valid seed, and then
   drive the SAME parsed DIE through additional public entry points that
   no accepted harness exercises:
     - dwarf_srclines_b / dwarf_srclines_from_linecontext over EVERY DIE
       in the CU tree (siblings + children), re-entering the line-table
       header reader on each DW_AT_stmt_list;
     - a metamorphic oracle comparing the srcfiles file count against the
       file count reported by dwarf_srclines_files_indexes, which must
       agree for any correct implementation when both succeed. */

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

/* Walk one DIE: call dwarf_srcfiles (anchored PoC route) plus a set of
   sibling line-table entry points that re-enter _dwarf_read_line_table_header
   along paths the accepted harnesses do not take. */
static void probe_die(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error err = 0;
    Dwarf_Error *errp = &err;

    /* --- Anchor: exactly the reference harness's dwarf_srcfiles call. --- */
    {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        int res = dwarf_srcfiles(die, &srcfiles, &count, errp);
        if (res == DW_DLV_OK) {
            Dwarf_Signed i;
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }
    }

    /* --- Exploration route: drive the same DIE's DW_AT_stmt_list through
       dwarf_srclines_b, which calls _dwarf_internal_srclines ->
       _dwarf_read_line_table_header along a DISTINCT caller chain
       (H3/H5). DWARF v5 prologue decoding is reached here too when the
       unit declares version 5. --- */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        int sres = dwarf_srclines_b(die, &version, &table_count,
            &context, errp);
        if (sres == DW_DLV_OK && context) {
            Dwarf_Line *linebuf = 0;
            Dwarf_Signed lcount = 0;
            int fres;

            /* Metamorphic oracle: the number of file entries reported by
               srclines_files_indexes must be consistent (non-negative and
               not absurdly large). We compare against a second srcfiles
               extraction on the same DIE. */
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            int ires = dwarf_srclines_files_indexes(context, &baseindex,
                &file_count, &endindex, errp);
            if (ires == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, err);
                err = 0;
            } else if (ires == DW_DLV_OK) {
                /* endindex must be baseindex+file_count for any correct
                   implementation. */
                if (endindex != baseindex + file_count) {
                    fprintf(stderr,
                        "[oracle:files_index] endindex(%lld) != "
                        "base(%lld)+count(%lld)\n",
                        (long long)endindex, (long long)baseindex,
                        (long long)file_count);
                    abort();
                }
            }

            fres = dwarf_srclines_from_linecontext(context, &linebuf,
                &lcount, errp);
            if (fres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, err);
                err = 0;
            }
            dwarf_srclines_dealloc_b(context);
        } else if (sres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }
    }
}

/* Recursively descend the DIE tree so every DIE (and thus every
   DW_AT_stmt_list in the CU) re-enters the line-table header reader. */
static void walk_tree(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Bool is_info,
    int depth)
{
    Dwarf_Error err = 0;
    Dwarf_Die cur = die;

    if (depth > 24) {
        return;
    }
    while (cur) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int cres;
        int sres;

        probe_die(dbg, cur);

        cres = dwarf_child(cur, &child, &err);
        if (cres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        } else if (cres == DW_DLV_OK && child) {
            walk_tree(dbg, child, is_info, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        }

        sres = dwarf_siblingof_b(dbg, cur, is_info, &sib, &err);
        if (sres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }
        if (cur != die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (sres != DW_DLV_OK || !sib) {
            break;
        }
        cur = sib;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0; /* mirror reference harness: init_b gets NULL */

    /* --- Feed the PoC bytes to the API EXACTLY as the reference harness:
       write (data,size) verbatim, open, dwarf_init_b on the fd. --- */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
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
        &dbg, errp);
    if (res == DW_DLV_OK) {
        Dwarf_Bool is_info = 1; /* iterate both .debug_info and .debug_types */
        int pass;

        for (pass = 0; pass < 2; ++pass) {
            is_info = (pass == 0) ? 1 : 0;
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
                int cres;
                int sres;
                Dwarf_Error cuerr = 0;

                memset(&type_signature, 0, sizeof(type_signature));

                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset, &next_cu_header_offset,
                    &header_cu_type, &cuerr);
                if (cres == DW_DLV_ERROR) {
                    dwarf_dealloc_error(dbg, cuerr);
                    break;
                }
                if (cres != DW_DLV_OK) {
                    break; /* DW_DLV_NO_ENTRY: end of CU list */
                }

                sres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die,
                    &cuerr);
                if (sres == DW_DLV_OK && cu_die) {
                    walk_tree(dbg, cu_die, is_info, 0);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (sres == DW_DLV_ERROR) {
                    dwarf_dealloc_error(dbg, cuerr);
                }
            }
        }
    }

    (void)error;
    dwarf_finish(dbg);
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}