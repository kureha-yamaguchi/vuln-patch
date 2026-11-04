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

/* Drive one CU DIE through the line-table reader region, taking a different
   route than the reference harness: iterate all CUs, use the files-indexes
   and subprog sibling entry points, and cross-check header-derived state. */
static void drive_die(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error error = 0;
    Dwarf_Line_Context context = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    int sres = 0;

    /* ANCHOR: this is the call path that reaches
       _dwarf_read_line_table_header -> the touched region. */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, &error);
    if (sres != DW_DLV_OK) {
        if (sres == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        return;
    }

    /* Metamorphic / consistency oracle: dwarf_srclines_version on the
       context must agree with the version and table_count that
       dwarf_srclines_b just reported from the same header parse. */
    {
        Dwarf_Unsigned version2 = 0;
        Dwarf_Small table_count2 = 0;
        int vres = dwarf_srclines_version(context, &version2,
            &table_count2, &error);
        if (vres == DW_DLV_OK) {
            if (version2 != version) {
                fprintf(stderr,
                    "[oracle:ltversion] version mismatch b=%llu ctx=%llu\n",
                    (unsigned long long)version,
                    (unsigned long long)version2);
                abort();
            }
            if (table_count2 != table_count) {
                fprintf(stderr,
                    "[oracle:lttablecount] table_count mismatch "
                    "b=%u ctx=%u\n",
                    (unsigned)table_count, (unsigned)table_count2);
                abort();
            }
        } else if (vres == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    }

    /* Route: two-level access path (logicals + actuals). */
    {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed count = 0;
        Dwarf_Line *linebuf_actuals = 0;
        Dwarf_Signed count_actuals = 0;
        int tres = dwarf_srclines_two_level_from_linecontext(context,
            &linebuf, &count,
            &linebuf_actuals, &count_actuals, &error);
        if (tres == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    }

    /* Route: files-indexes sibling entry point not in the reference set's
       exercised crash path ordering, then query each file by index. */
    {
        Dwarf_Signed baseindex = 0;
        Dwarf_Signed filecount = 0;
        Dwarf_Signed endindex = 0;
        int fres = dwarf_srclines_files_indexes(context, &baseindex,
            &filecount, &endindex, &error);
        if (fres == DW_DLV_OK) {
            Dwarf_Signed fi = 0;
            for (fi = baseindex; fi < endindex; ++fi) {
                const char *name = 0;
                Dwarf_Unsigned dirindex = 0;
                Dwarf_Unsigned modtime = 0;
                Dwarf_Unsigned flength = 0;
                Dwarf_Form_Data16 *md5 = 0;
                int ores = dwarf_srclines_files_data_b(context, fi,
                    &name, &dirindex, &modtime, &flength, &md5, &error);
                if (ores == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
            }
        } else if (fres == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    }

    /* Route: subprogram sibling entry points. */
    {
        Dwarf_Signed subcount = 0;
        int scres = dwarf_srclines_subprog_count(context, &subcount,
            &error);
        if (scres == DW_DLV_OK) {
            Dwarf_Signed si = 0;
            for (si = 1; si <= subcount; ++si) {
                const char *name = 0;
                Dwarf_Unsigned decl_file = 0;
                Dwarf_Unsigned decl_line = 0;
                int sdres = dwarf_srclines_subprog_data(context, si,
                    &name, &decl_file, &decl_line, &error);
                if (sdres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
            }
        } else if (scres == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    }

    /* Route: comp_dir and table offset queries over the same context. */
    {
        const char *compdir = 0;
        int cres = dwarf_srclines_comp_dir(context, &compdir, &error);
        if (cres == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    }
    {
        Dwarf_Unsigned off = 0;
        int ores = dwarf_srclines_table_offset(context, &off, &error);
        if (ores == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    }

    dwarf_srclines_dealloc_b(context);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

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
        if (res == DW_DLV_ERROR && dbg == 0) {
            /* no dbg to dealloc through */
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* NEW ROUTE: iterate over every CU, both is_info passes, rather than
       just the first CU as the reference harness does. Each CU's primary
       DIE is driven into the line-table header region. */
    {
        Dwarf_Bool is_info = 1;
        int pass = 0;
        for (pass = 0; pass < 2; ++pass) {
            int guard = 0;
            for (guard = 0; guard < 4096; ++guard) {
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
                int ncres = 0;
                int sres = 0;

                memset(&type_signature, 0, sizeof(type_signature));

                ncres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, &error);
                if (ncres == DW_DLV_NO_ENTRY) {
                    break;
                }
                if (ncres == DW_DLV_ERROR) {
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                    break;
                }

                sres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die,
                    &error);
                if (sres == DW_DLV_OK && cu_die) {
                    drive_die(dbg, cu_die);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (sres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
            }
            is_info = 0;
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}