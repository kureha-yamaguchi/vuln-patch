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
 * H4 route: reach _dwarf_read_line_table_header / operandmismatch through the
 * line-PRINTING / line-detail entry points rather than the dwarf_srcfiles path.
 *
 * New public API not used by the accepted set:
 *   - dwarf_srclines           (old single-level interface -> _dwarf_internal_srclines)
 *   - dwarf_srclines_version   (queries the parsed line context)
 *   - dwarf_srclines_dealloc   (old dealloc)
 *
 * The controlling fields of the root cause (standard_opcode_count /
 * opcode_base region in the .debug_line prologue) come straight from the
 * untrusted PoC bytes; we do NOT clamp them.  We only ensure the library takes
 * the line-table branch by handing it the PoC ELF unchanged, so libFuzzer
 * mutations of the prologue vary check_count/table_length freely.
 */

static void drive_line_printing(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error err = 0;
    int res = 0;

    /* ---- Route A: old single-level srclines interface. ----
       This reaches _dwarf_internal_srclines(die, is_new_interface=FALSE, ...)
       which calls _dwarf_read_line_table_header -> operandmismatch with the
       untrusted standard_opcode_count. */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;

        res = dwarf_srclines(die, &linebuf, &linecount, &err);
        if (res == DW_DLV_OK) {
            /* Walk a few lines so any lazily-decoded per-line state is
               actually touched before teardown. */
            Dwarf_Signed i = 0;
            for (i = 0; i < linecount && i < 256; ++i) {
                Dwarf_Unsigned lineno = 0;
                Dwarf_Addr addr = 0;
                Dwarf_Error e2 = 0;
                dwarf_lineno(linebuf[i], &lineno, &e2);
                if (e2) { dwarf_dealloc(dbg, e2, DW_DLA_ERROR); e2 = 0; }
                dwarf_lineaddr(linebuf[i], &addr, &e2);
                if (e2) { dwarf_dealloc(dbg, e2, DW_DLA_ERROR); e2 = 0; }
            }
            /* Old interface dealloc; library owns linebuf. */
            dwarf_srclines_dealloc(dbg, linebuf, linecount);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc(dbg, err, DW_DLA_ERROR);
            err = 0;
        }
    }

    /* ---- Route B: new two-level line-context interface, querying version. ----
       Distinct parse of the same prologue; dwarf_srclines_version exercises the
       version/table-count derived from the header after operandmismatch runs. */
    {
        Dwarf_Line_Context lc = 0;
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Error e3 = 0;

        res = dwarf_srclines_b(die, &version, &table_count, &lc, &e3);
        if (res == DW_DLV_OK && lc) {
            Dwarf_Unsigned qver = 0;
            Dwarf_Small qtab = 0;
            Dwarf_Error e4 = 0;

            dwarf_srclines_version(lc, &qver, &qtab, &e4);
            if (e4) { dwarf_dealloc(dbg, e4, DW_DLA_ERROR); e4 = 0; }

            /* Oracle: the version/table-count reported back from the context
               must agree with what dwarf_srclines_b returned.  Any correct
               implementation parses the prologue once; a disagreement means the
               header reader produced inconsistent state (e.g. after overrunning
               the opcode table).  Guard against the error case so we never
               report a false positive on rejected input. */
            if (dwarf_srclines_version(lc, &qver, &qtab, &e4) == DW_DLV_OK) {
                if (qver != version) {
                    fprintf(stderr,
                        "[oracle:line-version] srclines_b version=%llu "
                        "but context version=%llu\n",
                        (unsigned long long)version,
                        (unsigned long long)qver);
                    abort();
                }
            }
            if (e4) { dwarf_dealloc(dbg, e4, DW_DLA_ERROR); e4 = 0; }

            dwarf_srclines_dealloc_b(lc);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc(dbg, e3, DW_DLA_ERROR);
            e3 = 0;
        }
    }

    /* ---- Route C: the line-header check / print path. ----
       dwarf_print_lines is the public wrapper that routes into
       _dwarf_internal_printlines(die,...,only_line_header) -- the assigned H4
       site.  This re-reads the same prologue and runs operandmismatch along the
       printlines code path (distinct from the srclines path above). */
    {
        int lineheader_errcount = 0;
        Dwarf_Error e5 = 0;
        dwarf_print_lines(die, &e5, &lineheader_errcount);
        if (e5) { dwarf_dealloc(dbg, e5, DW_DLA_ERROR); e5 = 0; }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's bytes->API mapping: the whole input is the
       ELF object file written to a temp path and opened via dwarf_init_b.
       This keeps the recorded PoC a valid seed. */
    if (size < 64) {
        return 0;
    }

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h4.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (fwrite(data, 1, size, fp) != size) {
        fclose(fp);
        unlink(filename);
        return 0;
    }
    fclose(fp);

    Dwarf_Debug dbg = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;
    int res = DW_DLV_ERROR;

    int fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res == DW_DLV_OK && dbg) {
        /* Iterate CUs so multiple DW_AT_stmt_list offsets / prologues are
           exercised through the printing/srclines routes, not just the first. */
        Dwarf_Bool is_info = 1;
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
            int ncu = 0;
            Dwarf_Error cerr = 0;

            memset(&type_signature, 0, sizeof(type_signature));

            if (cu_guard++ > 64) {
                break;
            }

            ncu = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, &cerr);
            if (ncu == DW_DLV_ERROR) {
                dwarf_dealloc(dbg, cerr, DW_DLA_ERROR);
                break;
            }
            if (ncu == DW_DLV_NO_ENTRY) {
                break;
            }

            if (dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &cerr)
                == DW_DLV_OK) {
                drive_line_printing(dbg, cu_die);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            } else if (cerr) {
                dwarf_dealloc(dbg, cerr, DW_DLA_ERROR);
                cerr = 0;
            }
        }

        dwarf_finish(dbg);
    } else if (res == DW_DLV_ERROR) {
        /* dbg not usable on error init; nothing library-owned to free here. */
    }

    close(fuzz_fd);
    unlink(filename);
    return 0;
}