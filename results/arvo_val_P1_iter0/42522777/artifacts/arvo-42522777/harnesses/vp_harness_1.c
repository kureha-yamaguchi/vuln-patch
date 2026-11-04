/* Sibling-bug harness for libdwarf dwarf_srcfiles / operandmismatch /
 * _dwarf_read_line_table_header heap-buffer-overflow.
 *
 * Root cause: operandmismatch() iterates check_count entries over the
 * standard-opcode-lengths table AND the parallel linetable bytes, using
 * "if (i > table_length)" (off-by-one: should be >=) and otherwise reads
 * table[i]/linetable[i] without ensuring linetable[i] stays inside the
 * section buffer.  The line table header parser derives check_count from
 * attacker-controlled header fields, so a short/truncated .debug_line
 * section lets the read run off the heap-allocated section buffer loaded
 * by elf_load_nolibelf_section.
 *
 * Reference harness maps (data,size) directly to a temp file consumed by
 * dwarf_init_b.  We keep that exact mapping so the recorded PoC remains a
 * valid seed, then drive the parsed state into the line-table-header code
 * through MULTIPLE public entry points that all funnel into
 * _dwarf_read_line_table_header -> operandmismatch:
 *   - dwarf_srcfiles            (the original crash path)
 *   - dwarf_srclines_b          (_dwarf_internal_srclines path)
 *   - dwarf_check_lineheader_b / dwarf_print_lines (_dwarf_internal_printlines)
 * driven over every DIE in every CU, not just the first sibling of the
 * first CU, to reach the vulnerable region along paths the reference
 * target never exercises.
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

static void try_srcfiles(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Error error = 0;
    int res = dwarf_srcfiles(die, &srcfiles, &count, &error);
    if (res == DW_DLV_OK) {
        Dwarf_Signed i = 0;
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    } else if (res == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, error);
    }
}

static void try_srclines(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    Dwarf_Error error = 0;
    int sres;

    sres = dwarf_srclines_b(die, &version, &table_count, &context, &error);
    if (sres == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, error);
        return;
    }
    if (sres != DW_DLV_OK) {
        return;
    }

    /* Single-table path. */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        Dwarf_Error e2 = 0;
        int r = dwarf_srclines_from_linecontext(context, &linebuf,
            &linecount, &e2);
        if (r == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, e2);
        }
    }

    /* Two-level path (exercises more of the parsed line table). */
    {
        Dwarf_Line *lb = 0;
        Dwarf_Signed lc = 0;
        Dwarf_Line *lba = 0;
        Dwarf_Signed lca = 0;
        Dwarf_Error e3 = 0;
        int r = dwarf_srclines_two_level_from_linecontext(context,
            &lb, &lc, &lba, &lca, &e3);
        if (r == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, e3);
        }
    }

    /* File index accessors reach deeper into the header-derived data. */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        Dwarf_Error e4 = 0;
        int r = dwarf_srclines_files_indexes(context, &baseindex,
            &file_count, &endindex, &e4);
        if (r == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, e4);
        }
    }

    dwarf_srclines_dealloc_b(context);
}

static void try_lineheader(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error error = 0;
    int lineheader_errcount = 0;

    /* Both route into _dwarf_internal_printlines ->
       _dwarf_read_line_table_header -> operandmismatch. */
    if (dwarf_check_lineheader_b(die, &lineheader_errcount, &error)
        == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, error);
        error = 0;
    }
    if (dwarf_print_lines(die, &error, &lineheader_errcount)
        == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, error);
    }
}

/* Recurse over all DIEs in a CU, feeding each into the line-table paths. */
static void walk_die(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Bool is_info,
    int depth)
{
    if (!die || depth > 64) {
        return;
    }

    /* Drive every vulnerable entry point with this DIE. */
    try_srcfiles(dbg, die);
    try_srclines(dbg, die);
    try_lineheader(dbg, die);

    /* Child. */
    {
        Dwarf_Die child = 0;
        Dwarf_Error error = 0;
        int r = dwarf_child(die, &child, &error);
        if (r == DW_DLV_OK) {
            walk_die(dbg, child, is_info, depth + 1);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (r == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, error);
        }
    }

    /* Siblings. */
    {
        Dwarf_Die sib = 0;
        Dwarf_Error error = 0;
        int r = dwarf_siblingof_b(dbg, die, is_info, &sib, &error);
        if (r == DW_DLV_OK) {
            /* iterate rather than deep-recurse on siblings */
            Dwarf_Die cur = sib;
            int count = 0;
            while (cur && count < 4096) {
                Dwarf_Die next = 0;
                Dwarf_Error e2 = 0;
                int rr;

                try_srcfiles(dbg, cur);
                try_srclines(dbg, cur);
                try_lineheader(dbg, cur);

                {
                    Dwarf_Die child = 0;
                    Dwarf_Error ec = 0;
                    if (dwarf_child(cur, &child, &ec) == DW_DLV_OK) {
                        walk_die(dbg, child, is_info, depth + 1);
                        dwarf_dealloc(dbg, child, DW_DLA_DIE);
                    } else if (ec) {
                        dwarf_dealloc_error(dbg, ec);
                    }
                }

                rr = dwarf_siblingof_b(dbg, cur, is_info, &next, &e2);
                dwarf_dealloc(dbg, cur, DW_DLA_DIE);
                if (rr == DW_DLV_OK) {
                    cur = next;
                } else {
                    if (rr == DW_DLV_ERROR) {
                        dwarf_dealloc_error(dbg, e2);
                    }
                    cur = 0;
                }
                ++count;
            }
        } else if (r == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, error);
        }
    }
}

static void process_sections(Dwarf_Debug dbg, Dwarf_Bool is_info)
{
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
        Dwarf_Error error = 0;
        Dwarf_Die cu_die = 0;
        int res;

        memset(&type_signature, 0, sizeof(type_signature));

        res = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
            &version_stamp, &abbrev_offset, &address_size, &length_size,
            &extension_size, &type_signature, &typeoffset,
            &next_cu_header_offset, &header_cu_type, &error);
        if (res == DW_DLV_NO_ENTRY) {
            break;
        }
        if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, error);
            break;
        }

        res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
        if (res == DW_DLV_OK) {
            walk_die(dbg, cu_die, is_info, 0);
            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, error);
        }

        if (++cu_guard > 4096) {
            break;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    int fuzz_fd;
    Dwarf_Debug dbg = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;
    int res;

    /* Same byte-to-API mapping as the reference harness: raw bytes -> file. */
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", (int)getpid());

    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, 1, size, fp);
    }
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res == DW_DLV_OK) {
        /* Drive both the .debug_info and .debug_types CU streams, since
           both can carry DW_AT_stmt_list and reach the line header code. */
        process_sections(dbg, /*is_info=*/1);
        process_sections(dbg, /*is_info=*/0);
        dwarf_finish(dbg);
    }

    close(fuzz_fd);
    unlink(filename);
    return 0;
}