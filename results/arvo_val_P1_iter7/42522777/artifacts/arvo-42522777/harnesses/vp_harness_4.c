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
 * H4 harness: drive _dwarf_read_line_table_header's EXPERIMENTAL
 * two-level line table branch (version 0xf006) into operandmismatch
 * via dwarf_srcfiles / dwarf_srclines_b on the CU DIE.
 *
 * Strategy:
 *   - Keep the reference harness's bytes->file mapping so the recorded
 *     PoC remains a valid seed (same ELF container written to a temp
 *     file, parsed by dwarf_init_b).
 *   - Before parsing, we carve a few control bytes from the fuzz input
 *     and attempt to coerce the .debug_line header's version field to
 *     the experimental EXPERIMENTAL_LINE_TABLES_VERSION (0xf006) value
 *     by searching for a plausible line-table version halfword inside a
 *     working copy of the bytes. This pushes the parser into the branch
 *     that consumes the experimental layout and still calls
 *     operandmismatch with an unbounded opcode_base-1. The fuzzer owns
 *     opcode_base, header_length and the section end through subsequent
 *     bytes.
 *   - We do NOT clamp any controlling field to a safe value.
 */

#define EXP_LINE_VERSION 0xf006u

/* DWARF line-table version values the library accepts. */
static int looks_like_line_version(unsigned v)
{
    return v == 2 || v == 3 || v == 4 || v == 5 || v == EXP_LINE_VERSION;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16) {
        return 0;
    }

    /* Make a mutable copy so we can splice the experimental version in. */
    unsigned char *buf = (unsigned char *)malloc(size);
    if (!buf) {
        return 0;
    }
    memcpy(buf, data, size);

    /*
     * Carve control bytes from the FRONT of the fuzz input (these fields
     * are given to libFuzzer at full range -- no clamping):
     *   ctl[0..1] : selects which candidate line-version halfword we
     *               rewrite to the experimental 0xf006 value.
     *   ctl[2]    : a bias byte the fuzzer can use to steer which
     *               occurrence to patch.
     * The rest of the bytes remain the ELF container and are consumed
     * by the real parser (sh_size/sh_offset, unit_length, header_length,
     * opcode_base, etc. all stay fuzzer-owned).
     */
    unsigned which = ((unsigned)buf[0] << 8) | (unsigned)buf[1];
    unsigned bias = (unsigned)buf[2];

    /*
     * Scan the buffer for a little-endian 16-bit value that already looks
     * like a valid line-table version, and rewrite the chosen one to the
     * experimental two-level version 0xf006. This nudges a (v2-4) PoC and
     * its mutations into the experimental branch of
     * _dwarf_read_line_table_header without re-encoding the input.
     *
     * We never alter the ELF magic region (first 64 bytes) so the ELF
     * header stays parseable.
     */
    {
        size_t start = 64;
        size_t count = 0;
        size_t target = 0;
        size_t i;

        if (size > start + 2) {
            /* First pass: count candidate version halfwords. */
            for (i = start; i + 1 < size; ++i) {
                unsigned v = (unsigned)buf[i] | ((unsigned)buf[i + 1] << 8);
                if (looks_like_line_version(v)) {
                    ++count;
                }
            }
            if (count) {
                target = (which + bias) % count;
                /* Second pass: rewrite the target occurrence to 0xf006. */
                size_t seen = 0;
                for (i = start; i + 1 < size; ++i) {
                    unsigned v = (unsigned)buf[i] | ((unsigned)buf[i + 1] << 8);
                    if (looks_like_line_version(v)) {
                        if (seen == target) {
                            buf[i]     = (unsigned char)(EXP_LINE_VERSION & 0xff);
                            buf[i + 1] = (unsigned char)((EXP_LINE_VERSION >> 8) & 0xff);
                            break;
                        }
                        ++seen;
                    }
                }
            }
        }
    }

    /* Write the (possibly patched) container to a temp file, as the
       reference harness does -- this preserves the PoC bytes->API
       mapping that makes the seed valid. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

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
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;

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
        if (dbg) {
            dwarf_finish(dbg);
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate CUs; for each, drive dwarf_srcfiles and the srclines
       two-level path so the experimental (0xf006) header is parsed. */
    for (;;) {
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
        int cres;

        memset(&type_signature, 0, sizeof(type_signature));

        cres = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
        if (cres == DW_DLV_ERROR) {
            if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
            break;
        }
        if (cres == DW_DLV_NO_ENTRY) {
            break;
        }

        cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (cres != DW_DLV_OK) {
            if (cres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
            /* keep iterating CUs */
            continue;
        }

        /* ---- NEW ROUTE: srclines_b + two-level before the anchor ---- */
        {
            Dwarf_Unsigned version = 0;
            Dwarf_Small table_count = 0;
            Dwarf_Line_Context context = 0;
            int sres;

            sres = dwarf_srclines_b(cu_die, &version, &table_count,
                &context, errp);
            if (sres == DW_DLV_OK && context) {
                Dwarf_Line *linebuf = 0;
                Dwarf_Signed linecount = 0;
                Dwarf_Line *linebuf_actuals = 0;
                Dwarf_Signed linecount_actuals = 0;
                Dwarf_Unsigned ver_actuals = 0;
                Dwarf_Small tc2 = 0;
                int tres;

                /* Exercise the two-level (experimental) accessor. */
                tres = dwarf_srclines_two_level_from_linecontext(
                    context, &linebuf, &linecount,
                    &linebuf_actuals, &linecount_actuals, errp);
                if (tres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                (void)ver_actuals;
                (void)tc2;
                dwarf_srclines_dealloc_b(context);
                context = 0;
            } else if (sres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }

        /* ---- ANCHOR: dwarf_srcfiles (reaches operandmismatch) ---- */
        {
            Dwarf_Signed count = 0;
            char **srcfiles = 0;
            int fres;

            fres = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
            if (fres == DW_DLV_OK) {
                Dwarf_Signed i;
                for (i = 0; i < count; ++i) {
                    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                }
                dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
            } else if (fres == DW_DLV_ERROR && error) {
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