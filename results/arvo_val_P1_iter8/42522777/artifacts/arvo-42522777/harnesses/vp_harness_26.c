#include <dwarf.h>
#include <libdwarf.h>
#include <fcntl.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/*
 * H1: reach operandmismatch via _dwarf_internal_srclines through a
 * NEW public entry point: dwarf_srclines_two_level_from_die (older
 * two-level interface), which no accepted harness calls. We drive the
 * same PoC bytes (same byte-to-API mapping as the reference harness)
 * through this different call sequence BEFORE the anchored dwarf_srcfiles,
 * walking into child DIEs as well so the untrusted standard_opcode_count
 * in the .debug_line prologue is consumed along an unhardened path.
 */

static void drive_die(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    /* NEW ROUTE: older two-level srclines-from-die interface.
       This reaches _dwarf_internal_srclines -> _dwarf_read_line_table_header
       -> operandmismatch via a path the accepted set does not call. */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        Dwarf_Line *linebuf_actuals = 0;
        Dwarf_Signed linecount_actuals = 0;
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        int tres = dwarf_srclines_two_level_from_die(
            die, &version, &table_count,
            &linebuf, &linecount,
            &linebuf_actuals, &linecount_actuals,
            errp);
        if (tres == DW_DLV_OK) {
            /* Free the one/two-level buffers. The two-level variant
               shares the single-table dealloc for the first table. */
            dwarf_srclines_dealloc(dbg, linebuf, linecount);
            if (linebuf_actuals && linebuf_actuals != linebuf) {
                dwarf_srclines_dealloc(dbg, linebuf_actuals,
                    linecount_actuals);
            }
        } else if (tres == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }

    /* ANCHOR: reproduce the original route last so that on the FIXED
       build the whole new route above is exercised first. */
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
        } else if (res == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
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
        fwrite(data, size, 1, fp);
    }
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
    if (res == DW_DLV_OK) {
        Dwarf_Bool is_info = 1;
        int cu_rounds = 0;

        /* Iterate CUs so the fuzzer can place the line table in any CU. */
        for (; cu_rounds < 8; ++cu_rounds) {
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
            nres = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (nres == DW_DLV_ERROR) {
                if (errp && *errp) {
                    dwarf_dealloc_error(dbg, *errp);
                    *errp = 0;
                }
                break;
            }
            if (nres == DW_DLV_NO_ENTRY) {
                break;
            }

            nres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (nres != DW_DLV_OK) {
                if (nres == DW_DLV_ERROR && errp && *errp) {
                    dwarf_dealloc_error(dbg, *errp);
                    *errp = 0;
                }
                continue;
            }

            drive_die(dbg, cu_die, errp);

            /* Walk one level of children too: another DIE in the same CU
               can hold DW_AT_stmt_list, giving a distinct call into the
               line-table header reader. */
            {
                Dwarf_Die child = 0;
                int cres = dwarf_child(cu_die, &child, errp);
                if (cres == DW_DLV_OK) {
                    int siblings = 0;
                    Dwarf_Die cur = child;
                    for (; cur && siblings < 16; ++siblings) {
                        Dwarf_Die next = 0;
                        drive_die(dbg, cur, errp);
                        int sres = dwarf_siblingof_b(dbg, cur, is_info,
                            &next, errp);
                        dwarf_dealloc(dbg, cur, DW_DLA_DIE);
                        if (sres != DW_DLV_OK) {
                            if (sres == DW_DLV_ERROR && errp && *errp) {
                                dwarf_dealloc_error(dbg, *errp);
                                *errp = 0;
                            }
                            cur = 0;
                            break;
                        }
                        cur = next;
                    }
                    if (cur) {
                        dwarf_dealloc(dbg, cur, DW_DLA_DIE);
                    }
                } else if (cres == DW_DLV_ERROR && errp && *errp) {
                    dwarf_dealloc_error(dbg, *errp);
                    *errp = 0;
                }
            }

            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        }

        dwarf_finish(dbg);
    } else {
        if (res == DW_DLV_ERROR && errp && *errp) {
            /* dbg may be unusable; just leak the error object safely. */
        }
    }

    close(fuzz_fd);
    unlink(filename);
    return 0;
}