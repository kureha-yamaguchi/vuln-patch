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
 * H5: operandmismatch off-by-one ('i > table_length' lets i==table_length
 * through) and the unbounded opcode_base-1 heap read.
 *
 * Route divergence from the reference harness:
 *   - we carve the opcode_base control field explicitly from the fuzz
 *     bytes and splice it into the raw file image before handing it to
 *     the library, so the fuzzer directly owns the value that becomes
 *     check_count = opcode_base-1;
 *   - before the anchored dwarf_srcfiles() call we drive the SAME parsed
 *     CU through dwarf_srclines_b -> _dwarf_internal_srclines (the other
 *     caller of _dwarf_read_line_table_header) and then through
 *     dwarf_srclines_files_indexes (not exercised by any accepted
 *     harness), so on a fixed build the whole new route is explored.
 */

/* Locate a '.debug_line' section-ish region and bump its opcode_base.
 * We cannot parse the full ELF robustly here, so we take a byte-driven
 * approach: the first few fuzz bytes select an offset into the image and
 * a new opcode_base value, and we overwrite that single byte. Giving the
 * fuzzer the whole range of opcode_base (including >= static table size)
 * is exactly the H5 trigger condition. */
static void splice_opcode_base(uint8_t *buf, size_t size)
{
    if (size < 8) {
        return;
    }
    /* carve a target offset from fuzz bytes (unclamped intent: full range,
       then reduced modulo size so it lands inside the image) */
    size_t off =
        ((size_t)buf[0]) |
        ((size_t)buf[1] << 8) |
        ((size_t)buf[2] << 16) |
        ((size_t)buf[3] << 24);
    uint8_t newval = buf[4];            /* becomes opcode_base */
    /* bias toward large opcode_base so check_count exceeds the static
       standard-opcode table size (the H5 off-by-one condition) */
    if (buf[5] & 1) {
        newval = 0xff;
    }
    if (size > 0) {
        off = off % size;
    }
    /* Only overwrite if the carve byte says so, so the unmodified PoC is
       still a valid seed that reaches the original site. */
    if (buf[6] & 1) {
        buf[off] = newval;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    uint8_t *buf = 0;

    if (size == 0) {
        return 0;
    }
    buf = (uint8_t *)malloc(size);
    if (!buf) {
        return 0;
    }
    memcpy(buf, data, size);

    /* H5: directly own the opcode_base control field. */
    splice_opcode_base(buf, size);

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        free(buf);
        return 0;
    }
    fwrite(buf, 1, size, fp);
    fclose(fp);
    free(buf);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = &error;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        dwarf_finish(dbg);
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate CUs; for each CU, drive the SAME parsed state through two
       different callers of _dwarf_read_line_table_header before the
       anchored dwarf_srcfiles call. */
    for (int cu = 0; cu < 8; ++cu) {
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
        Dwarf_Die cu_die = 0;

        memset(&type_signature, 0, sizeof(type_signature));

        res = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
        if (res != DW_DLV_OK) {
            if (res == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
            break;
        }

        res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (res != DW_DLV_OK) {
            if (res == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
            continue;
        }

        /* NEW ROUTE 1: _dwarf_internal_srclines via dwarf_srclines_b,
           the OTHER caller of _dwarf_read_line_table_header /
           operandmismatch. This exercises the header parse with our
           spliced opcode_base along a path dwarf_srcfiles does not take. */
        {
            Dwarf_Unsigned version = 0;
            Dwarf_Small table_count = 0;
            Dwarf_Line_Context line_context = 0;
            int sres = dwarf_srclines_b(cu_die, &version, &table_count,
                &line_context, errp);
            if (sres == DW_DLV_OK && line_context) {
                /* NEW ROUTE 2: dwarf_srclines_files_indexes - not
                   exercised by any accepted harness. Reads the
                   file-index state produced by the same header parse. */
                Dwarf_Signed baseindex = 0;
                Dwarf_Signed file_count = 0;
                Dwarf_Signed endindex = 0;
                int fres = dwarf_srclines_files_indexes(line_context,
                    &baseindex, &file_count, &endindex, errp);
                if (fres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                dwarf_srclines_dealloc_b(line_context);
                line_context = 0;
            } else if (sres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }

        /* ANCHOR: the recorded crash site. On the vulnerable build this
           reproduces; on the fixed build the new routes above have
           already run and the fuzzer explores from there. */
        {
            Dwarf_Signed count = 0;
            char **srcfiles = 0;
            int sr = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
            if (sr == DW_DLV_OK) {
                for (Dwarf_Signed i = 0; i < count; ++i) {
                    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                }
                dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
            } else if (sr == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }

        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        cu_die = 0;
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