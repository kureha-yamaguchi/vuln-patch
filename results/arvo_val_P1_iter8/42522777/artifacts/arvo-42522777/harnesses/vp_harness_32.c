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

/* Keep the reference harness byte-to-API mapping for the PoC:
   write (data,size) verbatim to a temp file, open it, init libdwarf,
   walk the first CU, siblingof, then dwarf_srcfiles on that DIE.
   That reproduces the anchored crash path exactly.

   EXPLORE (H3 / new route): after the anchor, iterate every CU and
   recurse into every DIE calling dwarf_srclines_b and
   dwarf_srclines_files_data_b, reaching _dwarf_read_line_table_header
   through _dwarf_internal_srclines on DIEs the reference harness never
   touches, so the DWARF v5 prologue branch is exercised on arbitrary
   DIEs/CUs the fuzzer discovers. */

static void drive_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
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

/* Reach _dwarf_read_line_table_header via _dwarf_internal_srclines
   (a distinct caller from dwarf_srcfiles). */
static void drive_srclines(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres = dwarf_srclines_b(die, &version, &table_count, &context, errp);
    if (sres == DW_DLV_OK && context) {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        if (dwarf_srclines_files_indexes(context, &baseindex,
                &file_count, &endindex, errp) == DW_DLV_OK) {
            Dwarf_Signed fi = 0;
            for (fi = baseindex; fi < endindex; ++fi) {
                Dwarf_Unsigned dirindex = 0;
                Dwarf_Unsigned modtime = 0;
                Dwarf_Unsigned flength = 0;
                Dwarf_Form_Data16 *md5 = 0;
                const char *name = 0;
                dwarf_srclines_files_data_b(context, fi, &name, &dirindex,
                    &modtime, &flength, &md5, errp);
            }
        }
        dwarf_srclines_dealloc_b(context);
    }
}

/* Recurse through the DIE tree, driving each DIE into the line-table
   reader. Bounded depth/breadth to keep per-input work small. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Bool is_info,
    int depth, Dwarf_Error *errp)
{
    Dwarf_Die cur = die;
    int siblings = 0;

    if (depth > 24) {
        return;
    }
    while (cur) {
        Dwarf_Die child = 0;
        int cres;

        /* Drive this DIE through both line-table entry points. */
        drive_srcfiles(dbg, cur, errp);
        drive_srclines(dbg, cur, errp);

        cres = dwarf_child(cur, &child, errp);
        if (cres == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1, errp);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        }

        {
            Dwarf_Die sib = 0;
            int sres = dwarf_siblingof_b(dbg, cur, is_info, &sib, errp);
            if (cur != die) {
                dwarf_dealloc(dbg, cur, DW_DLA_DIE);
            }
            if (sres == DW_DLV_OK && sib) {
                cur = sib;
                if (++siblings > 64) {
                    dwarf_dealloc(dbg, cur, DW_DLA_DIE);
                    break;
                }
            } else {
                cur = 0;
            }
        }
    }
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
    int fuzz_fd = 0;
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
            int cu_count = 0;

            /* ANCHOR: first CU, exactly as reference harness, so the
               recorded PoC hits dwarf_srcfiles on the first DIE. */
            {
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
                static const Dwarf_Sig8 zerosignature;
                int cres;

                type_signature = zerosignature;
                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset, &next_cu_header_offset,
                    &header_cu_type, errp);
                if (cres == DW_DLV_OK) {
                    Dwarf_Die cu_die = 0;
                    int sres = dwarf_siblingof_b(dbg, NULL, is_info,
                        &cu_die, errp);
                    if (sres == DW_DLV_OK && cu_die) {
                        /* anchored path: same call as examplee() */
                        drive_srcfiles(dbg, cu_die, errp);
                        /* EXPLORE: walk this CU's whole tree through the
                           line-table reader (new route). */
                        walk_dies(dbg, cu_die, is_info, 0, errp);
                        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                    }
                    ++cu_count;
                }
            }

            /* EXPLORE: continue over the remaining CUs so other units
               (including DWARF v5 line units the fuzzer mutates in)
               reach _dwarf_read_line_table_header. */
            while (cu_count < 32) {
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
                static const Dwarf_Sig8 zerosignature;
                int cres;
                Dwarf_Die cu_die = 0;
                int sres;

                type_signature = zerosignature;
                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset, &next_cu_header_offset,
                    &header_cu_type, errp);
                if (cres != DW_DLV_OK) {
                    break;
                }
                sres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (sres == DW_DLV_OK && cu_die) {
                    walk_dies(dbg, cu_die, is_info, 0, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                }
                ++cu_count;
            }
        }
    }

    dwarf_finish(dbg);
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}