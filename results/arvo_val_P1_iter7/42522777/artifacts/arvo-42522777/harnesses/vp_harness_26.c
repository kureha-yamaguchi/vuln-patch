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

/* H4: experimental two-level line table (version 0xf006).
 *
 * Route: build the same ELF container as the PoC but, before handing it
 * to the library, splice the .debug_line unit version field to 0xf006
 * (EXPERIMENTAL_LINE_TABLES_VERSION). The fuzzer owns the experimental
 * offsets, opcode_base and the section end. We then iterate ALL CUs
 * (not just the first, as the reference harness does) and drive each CU
 * DIE through dwarf_srcfiles and dwarf_srclines_b so that
 * _dwarf_read_line_table_header runs the experimental-version branch and
 * reaches operandmismatch with an unbounded opcode_base-1.
 *
 * The anchor (unmodified PoC) still flows through dwarf_srcfiles exactly
 * as the reference harness mapped it: raw bytes -> file -> dwarf_init_b.
 */

/* EXPERIMENTAL_LINE_TABLES_VERSION is 0xf006 in the library.
   DWARF line versions are the small 16-bit value right after the initial
   length (4 bytes for 32-bit DWARF, or 0xffffffff + 8 bytes for 64-bit).
   We scan the whole file for a 32-bit length that plausibly introduces a
   line-table unit and overwrite the following 16-bit version with 0xf006,
   choosing WHICH candidate to patch from the fuzz bytes. This is a
   best-effort splice: on the real .debug_line bytes it forces the
   experimental branch; elsewhere it just mutates data the library
   validates and rejects. */

static void
splice_experimental_version(uint8_t *buf, size_t size, uint32_t selector)
{
    size_t i;
    size_t candcount = 0;
    size_t chosen;
    size_t found = 0;

    if (size < 8) {
        return;
    }
    /* First pass: count plausible unit-length + version positions. */
    for (i = 0; i + 6 <= size; ++i) {
        uint32_t len =
            (uint32_t)buf[i] |
            ((uint32_t)buf[i + 1] << 8) |
            ((uint32_t)buf[i + 2] << 16) |
            ((uint32_t)buf[i + 3] << 24);
        /* Reject 64-bit escape and absurd lengths; require the unit to
           fit (roughly) within the file so this looks like a real unit
           start. The version halfword sits at i+4. */
        if (len == 0 || len == 0xffffffffu) {
            continue;
        }
        if (len > size) {
            continue;
        }
        uint16_t ver =
            (uint16_t)buf[i + 4] |
            ((uint16_t)buf[i + 5] << 8);
        /* Only patch where a known small DWARF line version lives, so we
           land on a genuine .debug_line unit header rather than random
           bytes. */
        if (ver == 2 || ver == 3 || ver == 4 || ver == 5) {
            candcount++;
        }
    }
    if (candcount == 0) {
        return;
    }
    chosen = (size_t)(selector % candcount);

    /* Second pass: patch the chosen candidate to 0xf006. */
    for (i = 0; i + 6 <= size; ++i) {
        uint32_t len =
            (uint32_t)buf[i] |
            ((uint32_t)buf[i + 1] << 8) |
            ((uint32_t)buf[i + 2] << 16) |
            ((uint32_t)buf[i + 3] << 24);
        if (len == 0 || len == 0xffffffffu) {
            continue;
        }
        if (len > size) {
            continue;
        }
        uint16_t ver =
            (uint16_t)buf[i + 4] |
            ((uint16_t)buf[i + 5] << 8);
        if (ver == 2 || ver == 3 || ver == 4 || ver == 5) {
            if (found == chosen) {
                buf[i + 4] = 0x06;
                buf[i + 5] = 0xf0;
                return;
            }
            found++;
        }
    }
}

static void
drive_cu_die(Dwarf_Debug dbg, Dwarf_Die cu_die, Dwarf_Error *errp)
{
    /* dwarf_srcfiles: the anchored path that reaches
       _dwarf_read_line_table_header and operandmismatch. */
    {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        Dwarf_Signed i = 0;
        int res = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
        if (res == DW_DLV_OK) {
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        } else if (res == DW_DLV_ERROR) {
            if (errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
        }
    }

    /* dwarf_srclines_b: the sibling caller of the same header reader.
       Drives the experimental two-level header through a second route. */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context lcontext = 0;
        int sres = dwarf_srclines_b(cu_die, &version, &table_count,
            &lcontext, errp);
        if (sres == DW_DLV_OK) {
            Dwarf_Line *linebuf = 0;
            Dwarf_Signed lcount = 0;
            int fres = dwarf_srclines_from_linecontext(lcontext,
                &linebuf, &lcount, errp);
            if (fres == DW_DLV_ERROR) {
                if (errp && *errp) {
                    dwarf_dealloc_error(dbg, *errp);
                    *errp = 0;
                }
            }
            /* two-level is especially relevant for the 0xf006 variant */
            {
                Dwarf_Line *actuals = 0;
                Dwarf_Signed acount = 0;
                Dwarf_Line *logicals = 0;
                Dwarf_Signed lgcount = 0;
                Dwarf_Unsigned tlversion = 0;
                Dwarf_Small tltable_count = 0;
                int tres = dwarf_srclines_two_level_from_linecontext(
                    lcontext, &logicals, &lgcount,
                    &actuals, &acount, errp);
                (void)tlversion;
                (void)tltable_count;
                if (tres == DW_DLV_ERROR) {
                    if (errp && *errp) {
                        dwarf_dealloc_error(dbg, *errp);
                        *errp = 0;
                    }
                }
            }
            dwarf_srclines_dealloc_b(lcontext);
        } else if (sres == DW_DLV_ERROR) {
            if (errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
        }
    }

    /* check_lineheader_b: yet another route into the header parse that
       the reference harness only uses via exampled; we exercise it per
       CU here so the experimental branch gets a third driver. */
    {
        int lineheader_errcount = 0;
        dwarf_check_lineheader_b(cu_die, &lineheader_errcount, errp);
        if (errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    uint8_t *buf = 0;
    uint32_t selector = 0;

    if (size < 8) {
        return 0;
    }

    /* Copy so we can splice in place without touching libFuzzer's buffer. */
    buf = (uint8_t *)malloc(size);
    if (!buf) {
        return 0;
    }
    memcpy(buf, data, size);

    /* Carve the candidate selector from the first 4 bytes. These are the
       ELF magic in the real PoC, so mutating them here does not corrupt
       the container: we only read them to pick which .debug_line unit to
       convert to the experimental 0xf006 version. The fuzzer thus owns
       the choice of experimental unit without us clamping it. */
    selector =
        (uint32_t)buf[size - 4] |
        ((uint32_t)buf[size - 3] << 8) |
        ((uint32_t)buf[size - 2] << 16) |
        ((uint32_t)buf[size - 1] << 24);

    splice_experimental_version(buf, size, selector);

    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", (int)getpid());

    {
        FILE *fp = fopen(filename, "wb");
        if (!fp) {
            free(buf);
            return 0;
        }
        fwrite(buf, 1, size, fp);
        fclose(fp);
    }
    free(buf);

    {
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

        res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY,
            errhand, errarg, &dbg, errp);
        if (res == DW_DLV_OK) {
            Dwarf_Bool is_info = 1;
            int iterations = 0;

            /* Iterate ALL CUs, not just the first: each CU DIE can carry
               its own DW_AT_stmt_list pointing at a (now experimental)
               line-table unit, so this exposes more entries into
               _dwarf_read_line_table_header than the reference harness. */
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
                    &type_signature, &typeoffset,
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

                {
                    Dwarf_Die sib = 0;
                    int sres = dwarf_siblingof_b(dbg, NULL, is_info,
                        &sib, errp);
                    if (sres == DW_DLV_OK) {
                        cu_die = sib;
                    } else if (sres == DW_DLV_ERROR) {
                        if (errp && *errp) {
                            dwarf_dealloc_error(dbg, *errp);
                            *errp = 0;
                        }
                    }
                }

                if (cu_die) {
                    drive_cu_die(dbg, cu_die, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                    cu_die = 0;
                }

                if (++iterations > 64) {
                    break;
                }
            }
        } else if (res == DW_DLV_ERROR) {
            if (errp && *errp) {
                /* dbg may be unusable here; dealloc via dbg is still
                   valid when dbg was set, else the library owns it. */
                if (dbg) {
                    dwarf_dealloc_error(dbg, *errp);
                } 
                *errp = 0;
            }
        }

        dwarf_finish(dbg);
        close(fuzz_fd);
        unlink(filename);
    }

    return 0;
}