#include <dwarf.h>
#include "libdwarf.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Drive the input into dwarf_srcfiles / dwarf_srclines_b -> _dwarf_read_line_table_header
   -> operandmismatch, taking the H4 route (experimental two-level line table,
   version 0xf006). We keep the reference harness byte-to-API mapping: write the
   (possibly lightly patched) bytes to a file and dwarf_init_b over it.           */

static int drive_cu_die(Dwarf_Debug dbg, Dwarf_Die cu_die, Dwarf_Error *errp)
{
    int res = 0;

    /* New route #1: srclines_b / _dwarf_internal_srclines reaches the same
       header parser (operandmismatch) via a different caller than dwarf_srcfiles. */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context lc = 0;
        int sres = dwarf_srclines_b(cu_die, &version, &table_count, &lc, errp);
        if (sres == DW_DLV_OK) {
            Dwarf_Line *linebuf = 0;
            Dwarf_Signed linecount = 0;
            int fres = dwarf_srclines_from_linecontext(lc, &linebuf,
                &linecount, errp);
            (void)fres;
            dwarf_srclines_dealloc_b(lc);
        } else if (sres == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }

    /* Anchor: dwarf_srcfiles is the exact call path from the recorded PoC. */
    {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        Dwarf_Signed i = 0;
        res = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
        if (res == DW_DLV_OK) {
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        } else if (res == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }
    return res;
}

static void run_one(const uint8_t *buf, size_t sz)
{
    char filename[256];
    FILE *fp = 0;
    int fuzz_fd = -1;
    Dwarf_Debug dbg = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;

    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", (int)getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return;
    }
    if (sz) {
        fwrite(buf, 1, sz, fp);
    }
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res == DW_DLV_OK) {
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
        int cres = 0;
        int guard = 0;

        memset(&type_signature, 0, sizeof(type_signature));

        /* Iterate CUs; each CU DIE is driven into the line-table header parser. */
        while (guard++ < 64) {
            Dwarf_Die cu_die = 0;
            cres = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
                &version_stamp, &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (cres == DW_DLV_NO_ENTRY) {
                break;
            }
            if (cres == DW_DLV_ERROR) {
                if (errp && *errp) {
                    dwarf_dealloc_error(dbg, *errp);
                    *errp = 0;
                }
                break;
            }
            cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (cres == DW_DLV_OK && cu_die) {
                drive_cu_die(dbg, cu_die, errp);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            } else if (cres == DW_DLV_ERROR) {
                if (errp && *errp) {
                    dwarf_dealloc_error(dbg, *errp);
                    *errp = 0;
                }
            }
        }
    } else if (res == DW_DLV_ERROR && errp && *errp) {
        dwarf_dealloc_error(dbg, *errp);
        *errp = 0;
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Pass 1: the pristine PoC bytes, exactly as the reference harness maps them.
       This is the anchor so the recorded PoC still triggers immediately on a
       vulnerable build through the same dwarf_srcfiles path.                    */
    run_one(data, size);

    /* Pass 2: H4 route. Carve a candidate 16-bit offset from the first bytes and
       overwrite a 2-byte little-endian field there with 0xf006, the experimental
       two-level line-table version (EXPERIMENTAL_LINE_TABLES_VERSION). As the
       fuzzer mutates the input, that offset lands on the .debug_line version
       field, pushing _dwarf_read_line_table_header into the 0xf006 branch where
       the experimental header layout is parsed and operandmismatch is reached
       with a file-controlled opcode_base along a different field layout.        */
    if (size >= 8) {
        uint8_t *copy = (uint8_t *)malloc(size);
        if (copy) {
            size_t off;
            memcpy(copy, data, size);

            /* Candidate offset from bytes 4..7 so we don't disturb the ELF magic
               at bytes 0..3; keep it within range for the 2-byte patch.         */
            off = ((size_t)data[4]
                 | ((size_t)data[5] << 8)
                 | ((size_t)data[6] << 16));
            if (size > 2) {
                off = off % (size - 1);
            } else {
                off = 0;
            }
            if (off + 1 < size) {
                copy[off]     = 0x06; /* low byte  of 0xf006 */
                copy[off + 1] = 0xf0; /* high byte of 0xf006 */
            }
            run_one(copy, size);
            free(copy);
        }
    }

    return 0;
}