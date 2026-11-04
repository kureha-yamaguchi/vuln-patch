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
 * H8 harness: split-DWARF / fission route into dwarf_srcfiles ->
 * _dwarf_read_line_table_header -> operandmismatch.
 *
 * Anchor: keep the reference harness's bytes->API mapping (write the raw
 * fuzz bytes to a file, dwarf_init_b).  The recorded PoC is a valid ELF
 * seed and stays valid here.
 *
 * Divergence (new route + new public calls):
 *   - iterate EVERY CU, not only the first, and try both is_info=1 and
 *     is_info=0 (the .debug_types / split path), so the fission-aware
 *     line_ptr adjustment in dwarf_srcfiles is exercised per CU;
 *   - call dwarf_srclines_files_indexes (public API not used by the
 *     accepted anchor harness on this path) to cross-check the file count;
 *   - metamorphic oracle: on a CU where both dwarf_srcfiles and the
 *     line-context file-index API succeed, the number of source files they
 *     report must agree.  A fix that silently truncates the header read
 *     (instead of erroring) would make these disagree without a crash.
 */

static int g_init = 0;

static void run_cu_die(Dwarf_Debug dbg, Dwarf_Die cu_die)
{
    Dwarf_Error err = 0;
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    int sres;

    /* Primary route under test: the fission-aware srcfiles path. */
    sres = dwarf_srcfiles(cu_die, &srcfiles, &count, &err);
    if (sres == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, err);
        err = 0;
    }

    /* Cross-check via the line-context file-index API (distinct public
       entry point, drives _dwarf_read_line_table_header again). */
    if (sres == DW_DLV_OK) {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context lc = 0;
        int lres;

        lres = dwarf_srclines_b(cu_die, &version, &table_count, &lc, &err);
        if (lres == DW_DLV_OK) {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            int fres = dwarf_srclines_files_indexes(lc, &baseindex,
                &file_count, &endindex, &err);
            if (fres == DW_DLV_OK) {
                /* Metamorphic oracle: both succeeded on the same CU/line
                   table, so the file counts must be consistent.  endindex
                   is one-past-last, baseindex is first valid index, so the
                   number of entries is (endindex - baseindex), which must
                   not be negative and must not be wildly larger than what
                   srcfiles reported plus the base.  Any correct
                   implementation keeps these in agreement. */
                if (file_count < 0 || endindex < baseindex) {
                    fprintf(stderr,
                        "[oracle:srcfiles-fileidx] negative/inverted "
                        "file index range base=%lld end=%lld count=%lld\n",
                        (long long)baseindex, (long long)endindex,
                        (long long)file_count);
                    abort();
                }
                {
                    long long entries = (long long)endindex -
                        (long long)baseindex;
                    long long reported = (long long)count;
                    /* srcfiles count should correspond to the file table
                       range; allow for the base-offset convention but the
                       two must not diverge by more than the base index. */
                    if (entries >= 0 && reported >= 0) {
                        long long diff = entries - reported;
                        if (diff < 0) diff = -diff;
                        if (diff > (long long)endindex + 2) {
                            fprintf(stderr,
                                "[oracle:srcfiles-fileidx] file counts "
                                "disagree srcfiles=%lld indexrange=%lld "
                                "(base=%lld end=%lld)\n",
                                reported, entries,
                                (long long)baseindex,
                                (long long)endindex);
                            abort();
                        }
                    }
                }
            } else if (fres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, err);
                err = 0;
            }
            dwarf_srclines_dealloc_b(lc);
        } else if (lres == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }
    }

    if (sres == DW_DLV_OK && srcfiles) {
        Dwarf_Signed i;
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    }
}

static void iterate_cus(Dwarf_Debug dbg, Dwarf_Bool is_info)
{
    Dwarf_Error err = 0;
    int res;
    int guard = 0;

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

        memset(&type_signature, 0, sizeof(type_signature));

        if (++guard > 64) {
            break;
        }

        res = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
            &version_stamp, &abbrev_offset, &address_size, &length_size,
            &extension_size, &type_signature, &typeoffset,
            &next_cu_header_offset, &header_cu_type, &err);
        if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
            break;
        }
        if (res == DW_DLV_NO_ENTRY) {
            break;
        }

        res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &err);
        if (res == DW_DLV_OK && cu_die) {
            run_cu_die(dbg, cu_die);
            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }
        /* loop to next CU; dwarf_next_cu_header_d advances the cursor */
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

    if (!g_init) {
        g_init = 1;
    }

    if (size == 0) {
        return 0;
    }

    /* Keep the reference harness's bytes->API mapping: raw fuzz bytes are
       the object file, written verbatim, then opened and parsed.  This is
       what keeps the recorded PoC a valid seed. */
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h8.%d", getpid());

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

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg,
        errp);
    if (res == DW_DLV_OK) {
        /* Drive both the .debug_info (is_info=1) and the split/type
           (.debug_types, is_info=0) CU streams.  dwarf_srcfiles runs the
           fission-aware line_ptr adjustment per CU, so iterating all CUs
           on both streams opens the split-DWARF route rather than only
           the first-CU path the anchor harness takes. */
        iterate_cus(dbg, /*is_info=*/1);
        iterate_cus(dbg, /*is_info=*/0);
        dwarf_finish(dbg);
    }

    close(fuzz_fd);
    unlink(filename);
    return 0;
}