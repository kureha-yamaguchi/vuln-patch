#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "dwarf.h"
#include "libdwarf.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

/*
 * H1: operandmismatch via a DIFFERENT public route than the accepted set.
 *
 * Accepted harnesses drive dwarf_srcfiles / dwarf_srclines_b on the single
 * top-level CU DIE.  This harness instead:
 *   - descends into child DIEs with dwarf_child and drives EACH child DIE
 *     (and the CU DIE) through dwarf_srclines_b, so the untrusted
 *     standard_opcode_count / opcode-table bytes in .debug_line are consumed
 *     via _dwarf_internal_srclines -> _dwarf_read_line_table_header ->
 *     operandmismatch for DIEs that carry their own DW_AT_stmt_list;
 *   - adds a metamorphic oracle: dwarf_srclines_b must report the same
 *     line-table version on repeated calls against the same DIE, and the
 *     file-index base/count relation (baseindex + file_count == endindex)
 *     must hold for any correct implementation.
 *
 * The (data,size) ELF image is passed to the library verbatim (same
 * bytes-to-API mapping as the reference harness), so the recorded PoC stays
 * a valid seed.
 */

static void drive_die_lines(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error err = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres;

    sres = dwarf_srclines_b(die, &version, &table_count, &context, &err);
    if (sres != DW_DLV_OK) {
        if (sres == DW_DLV_ERROR && err) {
            dwarf_dealloc_error(dbg, err);
        }
        return;
    }

    /* Metamorphic oracle 1: the file-index relation must be internally
       consistent for any correct implementation. */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed file_count = 0;
        Dwarf_Signed endindex = 0;
        Dwarf_Error ferr = 0;
        int fres = dwarf_srclines_files_indexes(context, &baseindex,
            &file_count, &endindex, &ferr);
        if (fres == DW_DLV_OK) {
            if (baseindex + file_count != endindex) {
                fprintf(stderr,
                    "[oracle:fileindex] baseindex(%lld)+file_count(%lld)"
                    " != endindex(%lld)\n",
                    (long long)baseindex, (long long)file_count,
                    (long long)endindex);
                abort();
            }
        } else if (fres == DW_DLV_ERROR && ferr) {
            dwarf_dealloc_error(dbg, ferr);
        }
    }

    /* Metamorphic oracle 2: a second srclines pass over the same DIE must
       report the same version (idempotent read of the header). */
    {
        Dwarf_Unsigned version2 = 0;
        Dwarf_Small table_count2 = 0;
        Dwarf_Line_Context context2 = 0;
        Dwarf_Error verr = 0;
        int vres = dwarf_srclines_b(die, &version2, &table_count2,
            &context2, &verr);
        if (vres == DW_DLV_OK) {
            if (version2 != version) {
                fprintf(stderr,
                    "[oracle:version] re-read version %llu != %llu\n",
                    (unsigned long long)version2,
                    (unsigned long long)version);
                abort();
            }
            dwarf_srclines_dealloc_b(context2);
        } else if (vres == DW_DLV_ERROR && verr) {
            dwarf_dealloc_error(dbg, verr);
        }
    }

    dwarf_srclines_dealloc_b(context);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    int fuzz_fd;
    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    int res;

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
        &dbg, &error);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            /* dbg may be NULL here; dwarf_dealloc_error tolerates NULL dbg */
            dwarf_dealloc_error(dbg, error);
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    {
        Dwarf_Bool is_info = 1;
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
        int cu_iteration = 0;

        memset(&type_signature, 0, sizeof(type_signature));

        /* Walk multiple CUs so DIEs across the unit set reach the line
           header reader, not just the first CU. */
        while (cu_iteration < 64) {
            int ncres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, &error);
            if (ncres == DW_DLV_NO_ENTRY) {
                break;
            }
            if (ncres != DW_DLV_OK) {
                if (ncres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                break;
            }
            cu_iteration++;

            {
                Dwarf_Die cu_die = 0;
                int sibres = dwarf_siblingof_b(dbg, NULL, is_info,
                    &cu_die, &error);
                if (sibres == DW_DLV_OK && cu_die) {
                    Dwarf_Die child = 0;
                    int chres;

                    /* Drive the CU DIE itself. */
                    drive_die_lines(dbg, cu_die);

                    /* NEW ROUTE: descend into child DIEs with dwarf_child
                       and drive each through the line-table header reader. */
                    chres = dwarf_child(cu_die, &child, &error);
                    if (chres == DW_DLV_OK && child) {
                        int guard = 0;
                        Dwarf_Die cur = child;
                        while (cur && guard < 256) {
                            Dwarf_Die next = 0;
                            int sres2;

                            drive_die_lines(dbg, cur);

                            sres2 = dwarf_siblingof_b(dbg, cur, is_info,
                                &next, &error);
                            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
                            if (sres2 != DW_DLV_OK) {
                                if (sres2 == DW_DLV_ERROR && error) {
                                    dwarf_dealloc_error(dbg, error);
                                    error = 0;
                                }
                                cur = 0;
                                break;
                            }
                            cur = next;
                            guard++;
                        }
                        if (cur) {
                            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
                        }
                    } else if (chres == DW_DLV_ERROR && error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }

                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (sibres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}