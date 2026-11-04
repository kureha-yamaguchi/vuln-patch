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
 * Sibling-bug harness for the heap-buffer-overflow in operandmismatch(),
 * reached through dwarf_srcfiles() -> _dwarf_read_line_table_header().
 *
 * Root cause: _dwarf_read_line_table_header computes line-table geometry
 * (counts/lengths) from attacker-controlled fields and later indexes the
 * .debug_line section buffer with those counts without clamping them to the
 * actual section bounds; operandmismatch() reads table[i]/linetable[i] for
 * i < check_count while only guarding against table_length, so a corrupted
 * length/count walks past the heap allocation made by
 * elf_load_nolibelf_section.
 *
 * The reference harness drives dwarf_srcfiles via examplee() directly.
 * To add evidence we:
 *   (1) EXPLORE first: walk every DIE in every CU and drive the SIBLING
 *       entry paths into _dwarf_read_line_table_header that the reference
 *       harness does not exercise before the anchor:
 *          - dwarf_srclines_b / from_linecontext (_dwarf_internal_srclines)
 *          - dwarf_srclines_files_indexes (queries the parsed line context)
 *       and other queries on the same parsed state (comp_dir, attrs).
 *   (2) ADD AN ORACLE: dwarf_srclines_files_indexes must return an index
 *       range (baseindex..endindex) consistent with file_count. A correct
 *       implementation guarantees endindex - baseindex == file_count. If the
 *       library hands back a geometry whose bounds disagree, that is exactly
 *       the class of unclamped-count bug behind operandmismatch — report it
 *       even if no sanitizer fires.
 *   (3) ANCHOR last: call dwarf_srcfiles (via examplee) to reproduce the
 *       known path on the vulnerable build.
 *
 * The bytes-to-API mapping (write (data,size) to a temp file, dwarf_init_b)
 * is preserved verbatim so the recorded PoC remains a valid seed.
 */

static void check_files_indexes_oracle(Dwarf_Line_Context context)
{
    Dwarf_Signed baseindex = 0;
    Dwarf_Signed file_count = 0;
    Dwarf_Signed endindex = 0;
    Dwarf_Error e2 = 0;
    int r;

    if (!context) {
        return;
    }
    r = dwarf_srclines_files_indexes(context, &baseindex, &file_count,
        &endindex, &e2);
    if (r == DW_DLV_OK) {
        /* Any correct implementation: the half-open [baseindex,endindex)
           range must hold exactly file_count entries, and none may be
           negative. These are invariants of a well-formed line context,
           independent of DWARF version. A violation means the parser
           accepted a geometry whose bounds don't match its own count —
           the same unclamped-count defect that lets operandmismatch read
           out of bounds. */
        if (baseindex < 0 || endindex < 0 || file_count < 0) {
            fprintf(stderr,
                "[oracle:neg_index] base=%lld end=%lld count=%lld\n",
                (long long)baseindex, (long long)endindex,
                (long long)file_count);
            abort();
        }
        if ((endindex - baseindex) != file_count) {
            fprintf(stderr,
                "[oracle:range_count_mismatch] base=%lld end=%lld "
                "count=%lld (end-base=%lld)\n",
                (long long)baseindex, (long long)endindex,
                (long long)file_count,
                (long long)(endindex - baseindex));
            abort();
        }
    } else if (r == DW_DLV_ERROR) {
        if (e2) {
            /* nothing to dealloc without dbg handy here; context owns it */
        }
    }
}

/* Drive the sibling line-table entry path that goes through
   _dwarf_internal_srclines -> _dwarf_read_line_table_header, plus queries
   on the resulting context. Runs BEFORE the anchor. */
static void explore_srclines(Dwarf_Die die)
{
    Dwarf_Error error = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed linecount = 0;
    int sres;

    sres = dwarf_srclines_b(die, &version, &table_count, &context, &error);
    if (sres != DW_DLV_OK) {
        if (sres == DW_DLV_ERROR && error) {
            /* dbg not available; avoid dealloc mismatch, just drop */
            error = 0;
        }
        return;
    }

    /* Oracle on the parsed context before pulling the line buffer. */
    check_files_indexes_oracle(context);

    if (dwarf_srclines_from_linecontext(context, &linebuf, &linecount,
        &error) == DW_DLV_OK) {
        /* touch each line entry to exercise downstream readers */
        Dwarf_Signed i;
        for (i = 0; i < linecount; ++i) {
            Dwarf_Unsigned lineno = 0;
            Dwarf_Addr addr = 0;
            char *fname = 0;
            Dwarf_Error le = 0;
            dwarf_lineno(linebuf[i], &lineno, &le);
            dwarf_lineaddr(linebuf[i], &addr, &le);
            dwarf_linesrc(linebuf[i], &fname, &le);
        }
    }

    dwarf_srclines_dealloc_b(context);
}

/* Query other parsed state on the same DIE (comp_dir, attrs) to widen
   coverage before the anchored crash site. */
static void explore_queries(Dwarf_Die die)
{
    Dwarf_Error error = 0;
    char *name = 0;
    Dwarf_Half tag = 0;
    Dwarf_Attribute stmt_attr = 0;

    dwarf_diename(die, &name, &error);
    dwarf_tag(die, &tag, &error);

    if (dwarf_attr(die, DW_AT_stmt_list, &stmt_attr, &error) == DW_DLV_OK) {
        Dwarf_Half form = 0;
        Dwarf_Off off = 0;
        Dwarf_Error e2 = 0;
        dwarf_whatform(stmt_attr, &form, &e2);
        dwarf_global_formref(stmt_attr, &off, &e2);
    }
}

int examplee(Dwarf_Debug dbg, Dwarf_Die somedie, Dwarf_Error *error) {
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

/* Walk siblings of a CU root, exploring sibling paths then anchoring. */
static void walk_cu_dies(Dwarf_Debug dbg, Dwarf_Die cu_die)
{
    Dwarf_Die cur = cu_die;
    Dwarf_Error error = 0;
    int guard = 0;

    while (cur && guard < 4096) {
        Dwarf_Die child = 0;
        Dwarf_Die sib = 0;
        int r;

        /* EXPLORE first on this DIE */
        explore_queries(cur);
        explore_srclines(cur);

        /* ANCHOR: reproduce the known dwarf_srcfiles path */
        examplee(dbg, cur, &error);
        error = 0;

        /* descend into first child once, exploring its line tables too */
        if (dwarf_child(cur, &child, &error) == DW_DLV_OK && child) {
            explore_srclines(child);
            examplee(dbg, child, &error);
            error = 0;
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        }
        error = 0;

        r = dwarf_siblingof_b(dbg, cur, 1 /*is_info*/, &sib, &error);
        if (cur != cu_die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (r != DW_DLV_OK) {
            cur = 0;
            break;
        }
        cur = sib;
        ++guard;
    }
    if (cur && cur != cu_die) {
        dwarf_dealloc(dbg, cur, DW_DLA_DIE);
    }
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
            /* Iterate over all CUs in both .debug_info and .debug_types. */
            int pass;
            for (pass = 0; pass < 2; ++pass) {
                Dwarf_Bool is_info = (pass == 0) ? 1 : 0;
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
                    Dwarf_Error error = 0;
                    int cres;

                    memset(&type_signature, 0, sizeof(type_signature));

                    cres = dwarf_next_cu_header_d(dbg, is_info,
                        &cu_header_length, &version_stamp, &abbrev_offset,
                        &address_size, &length_size, &extension_size,
                        &type_signature, &typeoffset,
                        &next_cu_header_offset, &header_cu_type, &error);
                    if (cres != DW_DLV_OK) {
                        break;
                    }

                    if (dwarf_siblingof_b(dbg, NULL, is_info, &cu_die,
                        &error) == DW_DLV_OK && cu_die) {
                        walk_cu_dies(dbg, cu_die);
                        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                    }

                    if (++cu_guard > 4096) {
                        break;
                    }
                }
            }
            dwarf_finish(dbg);
        }
    }

    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}