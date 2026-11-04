#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "dwarf.h"
#include "libdwarf.h"

/*
 * Route: drive the fuzzed DWARF through dwarf_srclines_b (-> _dwarf_internal_srclines
 * -> _dwarf_read_line_table_header -> operandmismatch) and then through the
 * uncovered sibling API dwarf_srclines_files_indexes, which inspects the file
 * table that the line-table header reader populates.  This enters the same
 * under-fuzzed region as the known crash but via a different public entry
 * point and a different post-parse inspection path than dwarf_srcfiles.
 *
 * We additionally recurse over children DIEs and over all CUs so the
 * line-table header read is reached along several DIE paths.
 */

static void exercise_die_lines(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error error = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    int sres;

    /* Primary new route into the region: the v2 line-reader. */
    sres = dwarf_srclines_b(die, &version, &table_count, &context, &error);
    if (sres == DW_DLV_OK && context) {
        Dwarf_Line *linebuf = 0;
        Dwarf_Signed linecount = 0;
        int lres;

        /* Sibling API no accepted harness calls: inspect the parsed file
           index ranges the header reader produced. */
        {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            Dwarf_Error e2 = 0;
            int fres = dwarf_srclines_files_indexes(context,
                &baseindex, &file_count, &endindex, &e2);
            if (fres == DW_DLV_OK) {
                /* Oracle: the index window must be self-consistent for any
                   correct implementation. baseindex + file_count should equal
                   endindex (endindex is one-past-the-last). */
                if (file_count < 0 || baseindex < 0 || endindex < 0) {
                    fprintf(stderr,
                        "[oracle:files_indexes_negative] base=%lld count=%lld end=%lld\n",
                        (long long)baseindex, (long long)file_count,
                        (long long)endindex);
                    abort();
                }
                if (baseindex + file_count != endindex) {
                    fprintf(stderr,
                        "[oracle:files_indexes_mismatch] base=%lld count=%lld end=%lld\n",
                        (long long)baseindex, (long long)file_count,
                        (long long)endindex);
                    abort();
                }
            } else if (fres == DW_DLV_ERROR && e2) {
                dwarf_dealloc_error(dbg, e2);
            }
        }

        /* Two-level read: exercises the actuals path through the same context. */
        {
            Dwarf_Line *linebuf_actuals = 0;
            Dwarf_Signed linecount_actuals = 0;
            Dwarf_Signed lc = 0;
            Dwarf_Error e3 = 0;
            int tres = dwarf_srclines_two_level_from_linecontext(context,
                &linebuf, &lc, &linebuf_actuals, &linecount_actuals, &e3);
            if (tres == DW_DLV_ERROR && e3) {
                dwarf_dealloc_error(dbg, e3);
            }
        }

        /* Also plain from-linecontext accessor. */
        {
            Dwarf_Error e4 = 0;
            lres = dwarf_srclines_from_linecontext(context,
                &linebuf, &linecount, &e4);
            if (lres == DW_DLV_ERROR && e4) {
                dwarf_dealloc_error(dbg, e4);
            }
        }

        dwarf_srclines_dealloc_b(context);
    } else if (sres == DW_DLV_ERROR && error) {
        dwarf_dealloc_error(dbg, error);
        error = 0;
    }

    /* Anchor: also drive the originally-crashing entry so the recorded PoC
       still reaches operandmismatch on the vulnerable build, but only AFTER
       the new route above has run on the fixed build. */
    {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        Dwarf_Error e5 = 0;
        int res = dwarf_srcfiles(die, &srcfiles, &count, &e5);
        if (res == DW_DLV_OK) {
            Dwarf_Signed i;
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        } else if (res == DW_DLV_ERROR && e5) {
            dwarf_dealloc_error(dbg, e5);
        }
    }
}

static void walk_dies(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Bool is_info,
    int depth)
{
    if (!die || depth > 8) {
        return;
    }

    exercise_die_lines(dbg, die);

    /* Recurse into first child, then its siblings. */
    {
        Dwarf_Die child = 0;
        Dwarf_Error err = 0;
        int cres = dwarf_child(die, &child, &err);
        if (cres == DW_DLV_ERROR && err) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }
        while (cres == DW_DLV_OK && child) {
            Dwarf_Die next = 0;
            walk_dies(dbg, child, is_info, depth + 1);

            cres = dwarf_siblingof_b(dbg, child, is_info, &next, &err);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
            if (cres == DW_DLV_ERROR && err) {
                dwarf_dealloc_error(dbg, err);
                err = 0;
            }
            child = next;
        }
    }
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

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, &error);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            /* error may be a special no-dbg error; dbg likely null */
            if (dbg) {
                dwarf_dealloc_error(dbg, error);
            }
        }
        close(fuzz_fd);
        unlink(filename);
        if (dbg) {
            dwarf_finish(dbg);
        }
        return 0;
    }

    /* Iterate over all CUs in both .debug_info and .debug_types. */
    {
        Dwarf_Bool is_info;
        for (is_info = 1;; is_info = 0) {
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
                    &header_cu_type, &error);
                if (nres == DW_DLV_ERROR) {
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                    break;
                }
                if (nres == DW_DLV_NO_ENTRY) {
                    break;
                }

                nres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
                if (nres == DW_DLV_OK && cu_die) {
                    walk_dies(dbg, cu_die, is_info, 0);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (nres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
            }
            if (is_info == 0) {
                break;
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}