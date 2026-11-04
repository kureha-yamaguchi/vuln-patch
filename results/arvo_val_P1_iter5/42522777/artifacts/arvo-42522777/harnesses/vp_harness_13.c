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

/* H3: reach _dwarf_read_line_table_header / operandmismatch through the
   _dwarf_internal_printlines route (dwarf_print_lines) as well as through
   dwarf_srcfiles, across every CU and down into child DIEs, so the fuzzer
   can mutate the .debug_line prologue (version/opcode table) in experimental
   and other dialects.  The PoC byte->API mapping of the reference harness is
   preserved exactly: raw (data,size) -> temp file -> dwarf_init_b. */

/* drive one die (and its children/siblings) through the line-table readers */
static void walk_die(Dwarf_Debug dbg, Dwarf_Die die, int depth,
    Dwarf_Error *errp)
{
    if (!die || depth > 8) {
        return;
    }

    /* Route NOT taken by the reference harness for this die set:
       dwarf_print_lines drives _dwarf_internal_printlines ->
       _dwarf_read_line_table_header -> operandmismatch. */
    {
        int lineheader_errcount = 0;
        dwarf_print_lines(die, errp, &lineheader_errcount);
    }

    /* The anchored (PoC) route: dwarf_srcfiles -> _dwarf_read_line_table_header
       -> operandmismatch.  Same mapping as the reference harness's examplee. */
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
        } else if (res == DW_DLV_ERROR && errp && *errp) {
            /* exercise dwarf_errmsg_by_number, a not-yet-exercised fn */
            Dwarf_Unsigned en = dwarf_errno(*errp);
            char *msg = dwarf_errmsg_by_number(en);
            (void)msg;
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }

    /* Also exercise the srclines family for this die (another caller of
       _dwarf_read_line_table_header: _dwarf_internal_srclines). */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        int sres = dwarf_srclines_b(die, &version, &table_count,
            &context, errp);
        if (sres == DW_DLV_OK) {
            dwarf_srclines_dealloc_b(context);
        } else if (sres == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }

    /* Recurse into children (more DIEs potentially carrying DW_AT_stmt_list,
       reaching the line-table readers via different offsets). */
    {
        Dwarf_Die child = 0;
        int cres = dwarf_child(die, &child, errp);
        if (cres == DW_DLV_OK) {
            Dwarf_Die cur = child;
            int sibcount = 0;
            while (cur && sibcount < 64) {
                Dwarf_Die next = 0;
                walk_die(dbg, cur, depth + 1, errp);
                {
                    int nres = dwarf_siblingof_b(dbg, cur, 1, &next, errp);
                    dwarf_dealloc(dbg, cur, DW_DLA_DIE);
                    if (nres != DW_DLV_OK) {
                        if (nres == DW_DLV_ERROR && errp && *errp) {
                            dwarf_dealloc_error(dbg, *errp);
                            *errp = 0;
                        }
                        cur = 0;
                    } else {
                        cur = next;
                    }
                }
                ++sibcount;
            }
        } else if (cres == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    /* PRESERVE the reference harness byte->API mapping: raw bytes verbatim. */
    fwrite(data, 1, size, fp);
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            /* dbg may be null here; free standalone error */
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate BOTH .debug_info and .debug_types, EVERY CU (reference harness
       processed only the first CU).  Each CU's root die (and its children)
       is driven through dwarf_print_lines / dwarf_srcfiles / dwarf_srclines_b,
       so mutations of any CU's DW_AT_stmt_list offset and the .debug_line
       prologue (version incl. experimental/v4/v5, opcode table) reach
       _dwarf_read_line_table_header -> operandmismatch. */
    {
        int pass = 0;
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
                int cres = 0;

                memset(&type_signature, 0, sizeof(type_signature));

                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset, &next_cu_header_offset,
                    &header_cu_type, errp);
                if (cres == DW_DLV_NO_ENTRY) {
                    break;
                }
                if (cres == DW_DLV_ERROR) {
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                    break;
                }

                cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (cres == DW_DLV_OK && cu_die) {
                    walk_die(dbg, cu_die, 0, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (cres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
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