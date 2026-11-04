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
 * H6: _dwarf_add_to_files_list sibling-bug probe.
 *
 * Route divergence from accepted harnesses:
 *  - accepted harnesses call dwarf_srcfiles() only on the first CU's
 *    first sibling DIE. This harness walks EVERY CU and, within each CU,
 *    descends into child DIEs via dwarf_child() (a public entry point not
 *    used by the accepted set), calling dwarf_srcfiles() + the file-index
 *    query on each DIE that carries a DW_AT_stmt_list. That drives the
 *    untrusted line-table prologue (standard_opcode_count, directory/file
 *    entry counts) through _dwarf_read_line_table_header ->
 *    operandmismatch / _dwarf_add_to_files_list along DIEs the existing
 *    harnesses never reach.
 *  - Also exercises dwarf_srclines_files_indexes() to read back the
 *    file-entry list built from the header-declared counts, and applies a
 *    metamorphic oracle: the file index range reported must be internally
 *    consistent (baseindex <= endindex, and file_count == endindex-baseindex).
 *
 * The (data,size) -> file mapping is kept identical to the reference
 * harness so the recorded PoC remains a valid seed.
 */

static void process_one_die(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    /* --- srcfiles path (anchors the known crash site) --- */
    {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        int res = dwarf_srcfiles(die, &srcfiles, &count, errp);
        if (res == DW_DLV_OK) {
            Dwarf_Signed i = 0;
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        } else if (res == DW_DLV_ERROR) {
            if (errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
        }
    }

    /* --- srclines + file-index query path (new route through the
       same header/file-entry list parsing) --- */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        int sres = dwarf_srclines_b(die, &version, &table_count,
            &context, errp);
        if (sres == DW_DLV_OK) {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            int fres = dwarf_srclines_files_indexes(context,
                &baseindex, &file_count, &endindex, errp);
            if (fres == DW_DLV_OK) {
                /* Metamorphic / consistency oracle: the file-entry
                   index range reported after building the file list
                   must be internally coherent for any correct
                   implementation. A header-declared file count that
                   overran the section but was mis-accounted would
                   surface here as an inconsistent range. */
                if (baseindex > endindex) {
                    fprintf(stderr,
                        "[oracle:fileidx] baseindex %lld > endindex %lld\n",
                        (long long)baseindex, (long long)endindex);
                    abort();
                }
                if ((endindex - baseindex) != file_count) {
                    fprintf(stderr,
                        "[oracle:fileidx] file_count %lld != "
                        "endindex-baseindex %lld\n",
                        (long long)file_count,
                        (long long)(endindex - baseindex));
                    abort();
                }
            } else if (fres == DW_DLV_ERROR) {
                if (errp && *errp) {
                    dwarf_dealloc_error(dbg, *errp);
                    *errp = 0;
                }
            }
            dwarf_srclines_dealloc_b(context);
        } else if (sres == DW_DLV_ERROR) {
            if (errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
        }
    }
}

/* Recursively walk a DIE and its children/siblings, bounded. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die in_die,
    Dwarf_Bool is_info, int depth, Dwarf_Error *errp)
{
    Dwarf_Die cur = in_die;
    int sibcount = 0;

    if (depth > 6) {
        return;
    }
    while (cur) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int cres;
        int sres;

        process_one_die(dbg, cur, errp);

        /* descend into children (new entry point vs accepted set) */
        cres = dwarf_child(cur, &child, errp);
        if (cres == DW_DLV_OK) {
            walk_dies(dbg, child, is_info, depth + 1, errp);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (cres == DW_DLV_ERROR) {
            if (errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
        }

        /* advance to sibling */
        sres = dwarf_siblingof_b(dbg, cur, is_info, &sib, errp);
        if (cur != in_die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (sres == DW_DLV_OK) {
            cur = sib;
        } else {
            if (sres == DW_DLV_ERROR && errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
            cur = 0;
        }
        if (++sibcount > 64) {
            if (cur && cur != in_die) {
                dwarf_dealloc(dbg, cur, DW_DLA_DIE);
            }
            break;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    int fuzz_fd = -1;
    FILE *fp = 0;
    Dwarf_Debug dbg = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;

    if (size == 0) {
        return 0;
    }

    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());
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
        if (res == DW_DLV_ERROR && error) {
            /* dbg may be unusable; free via static path */
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        close(fuzz_fd);
        unlink(filename);
        if (dbg) {
            dwarf_finish(dbg);
        }
        return 0;
    }

    /* Iterate ALL CUs (both .debug_info variants), not just the first. */
    {
        Dwarf_Bool is_info;
        for (is_info = 1; is_info >= 0; --is_info) {
            int cu_guard = 0;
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
                int sres;

                memset(&type_signature, 0, sizeof(type_signature));

                nres = dwarf_next_cu_header_d(
                    dbg, is_info, &cu_header_length, &version_stamp,
                    &abbrev_offset, &address_size, &length_size,
                    &extension_size, &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, errp);
                if (nres != DW_DLV_OK) {
                    if (nres == DW_DLV_ERROR && error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                    break; /* done with this is_info space */
                }

                sres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (sres == DW_DLV_OK) {
                    walk_dies(dbg, cu_die, is_info, 0, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (sres == DW_DLV_ERROR) {
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                }

                if (++cu_guard > 256) {
                    break;
                }
            }
        }
    }

    if (error) {
        dwarf_dealloc_error(dbg, error);
        error = 0;
    }
    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}