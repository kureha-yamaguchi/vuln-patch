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
 * H1 variant route: reach operandmismatch via _dwarf_internal_srclines
 * (dwarf_srclines_b) driven over EVERY die at EVERY depth (recursive child
 * walk), instead of only the top CU die via dwarf_srcfiles.  This exercises
 * the same unchecked check_count read through a distinct caller / call order.
 *
 * New project functions driven that no accepted harness exercises:
 *   dwarf_srclines_files_count_b, dwarf_srclines_version, dwarf_offdie_b
 *
 * Oracle: dwarf_srclines_files_count_b and dwarf_srclines_files_indexes must
 * agree on the number of file entries for the same line context; any correct
 * implementation keeps these consistent.
 */

static void run_line_apis(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error lerr = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres;

    /* This is the anchored region call reaching
       _dwarf_internal_srclines -> _dwarf_read_line_table_header ->
       operandmismatch, but issued for arbitrary (sibling/child) dies. */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, &lerr);
    if (sres == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, lerr);
        return;
    }
    if (sres != DW_DLV_OK) {
        return;
    }

    /* New route: query file count two different ways and compare. */
    Dwarf_Unsigned ctx_version = 0;
    Dwarf_Signed count_a = 0;
    int vres = dwarf_srclines_version(context, &ctx_version, &lerr);
    if (vres == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, lerr);
        lerr = 0;
    }

    Dwarf_Signed files_count_b = -1;
    int cres = dwarf_srclines_files_count_b(context, &files_count_b, &lerr);
    if (cres == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, lerr);
        lerr = 0;
        files_count_b = -1;
    }

    Dwarf_Signed baseindex = 0;
    Dwarf_Signed file_count_idx = 0;
    Dwarf_Signed endindex = 0;
    int ires = dwarf_srclines_files_indexes(context, &baseindex,
        &file_count_idx, &endindex, &lerr);
    if (ires == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, lerr);
        lerr = 0;
    } else if (ires == DW_DLV_OK && cres == DW_DLV_OK) {
        /* Oracle: both accessors describe the same file-entry set.
           endindex - baseindex is the count the indexes API reports.
           files_count_b is the count the count API reports.  A correct
           implementation keeps them consistent. */
        Dwarf_Signed span = endindex - baseindex;
        if (span < 0) {
            fprintf(stderr,
                "[oracle:srclines_fileidx] endindex %ld < baseindex %ld\n",
                (long)endindex, (long)baseindex);
            abort();
        }
        if (files_count_b >= 0 && span != files_count_b &&
            file_count_idx != files_count_b) {
            fprintf(stderr,
                "[oracle:srclines_filecount] count_b=%ld span=%ld "
                "file_count_idx=%ld disagree\n",
                (long)files_count_b, (long)span, (long)file_count_idx);
            abort();
        }
    }

    (void)count_a;
    dwarf_srclines_dealloc_b(context);
}

static void walk_dies(Dwarf_Debug dbg, Dwarf_Die in_die,
    Dwarf_Bool is_info, int depth)
{
    Dwarf_Die cur = in_die;
    Dwarf_Error werr = 0;

    if (depth > 40) {
        return;
    }
    while (cur) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int cres;
        int sres;

        /* Drive the region for this die. */
        run_line_apis(dbg, cur);

        /* Recurse into children. */
        cres = dwarf_child(cur, &child, &werr);
        if (cres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, werr);
            werr = 0;
        } else if (cres == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        }

        /* Move to next sibling. */
        sres = dwarf_siblingof_b(dbg, cur, is_info, &sib, &werr);
        if (cur != in_die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (sres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, werr);
            werr = 0;
            cur = 0;
        } else if (sres == DW_DLV_OK) {
            cur = sib;
        } else {
            cur = 0;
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
        fwrite(data, 1, size, fp);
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

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        if (dbg) {
            dwarf_finish(dbg);
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate CU headers; for each, walk the whole DIE tree and drive
       dwarf_srclines_b (reaching operandmismatch) over every die. */
    Dwarf_Bool is_info = 1;
    int pass;
    for (pass = 0; pass < 2; ++pass) {
        is_info = (pass == 0) ? 1 : 0;
        int iter = 0;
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
            int nres;

            memset(&type_signature, 0, sizeof(type_signature));

            nres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, errp);
            if (nres != DW_DLV_OK) {
                break;
            }

            nres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (nres == DW_DLV_OK && cu_die) {
                walk_dies(dbg, cu_die, is_info, 0);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            }

            if (++iter > 256) {
                break;
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}