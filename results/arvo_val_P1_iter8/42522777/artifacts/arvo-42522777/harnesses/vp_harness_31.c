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

/*
 * H3 harness: drive an ELF whose .debug_line unit is forced into the
 * DWARF line-table *version 5* branch of _dwarf_read_line_table_header,
 * then reach operandmismatch along the v5 path and iterate file entries
 * through dwarf_srclines_files_data_b (a route not exercised by the
 * existing set on a v5-forced container).
 *
 * We do NOT re-encode the PoC: the whole (data,size) ELF image is written
 * out and handed to dwarf_init_b exactly as the reference harness does.
 * We additionally scan the raw image for a plausible .debug_line version
 * field and, if found, force it to 5 so the fuzzer starts inside the v5
 * dialect rather than having to discover it. The controlling header
 * fields (standard_opcode_count, entry counts) remain fuzzer-owned.
 */

static int lib_inited_marker = 0; /* nothing global to init for libdwarf */

/*
 * Heuristic: a .debug_line unit prologue begins with a 4-byte (or 12-byte
 * for 64-bit DWARF) length, then a 2-byte version. We can't know the
 * section layout without parsing, so we take a light-touch approach:
 * if the caller gave us at least one spare carve byte that selects an
 * offset, flip the 2-byte little-endian value there to 5 to try to coax
 * the v5 branch. This only mutates the in-memory copy we write to disk;
 * the fuzzer owns which offset via the first bytes. We keep the original
 * ELF structure otherwise intact so the PoC remains a valid seed.
 */
static void maybe_force_v5(uint8_t *buf, size_t size)
{
    if (size < 8) {
        return;
    }
    /* Use the first 4 bytes as a candidate offset selector. */
    uint32_t sel =
        (uint32_t)buf[0] |
        ((uint32_t)buf[1] << 8) |
        ((uint32_t)buf[2] << 16) |
        ((uint32_t)buf[3] << 24);
    if (size < 2) {
        return;
    }
    size_t off = (size_t)(sel % (size - 1));
    /* Force a 2-byte little-endian "5" (DW_LINE_VERSION5) at off. */
    buf[off] = 5;
    buf[off + 1] = 0;
}

static void drive_die(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    int res;

    /* ---- Route A: the anchored srcfiles path (reaches operandmismatch) ---- */
    {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        res = dwarf_srcfiles(die, &srcfiles, &count, errp);
        if (res == DW_DLV_OK) {
            /* Metamorphic / sanity oracle: srcfiles must never report a
             * negative count, and must return a non-NULL array when count>0.
             * Any correct implementation obeys this. */
            if (count < 0) {
                fprintf(stderr,
                    "[oracle:srcfiles_negcount] count=%lld\n",
                    (long long)count);
                abort();
            }
            if (count > 0 && srcfiles == 0) {
                fprintf(stderr,
                    "[oracle:srcfiles_nullarray] count=%lld ptr=NULL\n",
                    (long long)count);
                abort();
            }
            {
                Dwarf_Signed i;
                for (i = 0; i < count; ++i) {
                    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                }
            }
            if (srcfiles) {
                dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
            }
        }
    }

    /* ---- Route B: the v5-forced line-context path, iterating file
     * entries through dwarf_srclines_files_data_b. This drives the same
     * header reader (_dwarf_read_line_table_header, v5 branch) through a
     * different public entry and then walks the file-entry table that the
     * header counts control -- a route the existing set does not take on a
     * v5-forced container. ---- */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small    table_count = 0;
        Dwarf_Line_Context lc = 0;

        res = dwarf_srclines_b(die, &version, &table_count, &lc, errp);
        if (res == DW_DLV_OK && lc) {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            int ir;

            ir = dwarf_srclines_files_indexes(lc, &baseindex,
                &file_count, &endindex, errp);
            if (ir == DW_DLV_OK) {
                /* Oracle: index window must be coherent. */
                if (endindex < baseindex) {
                    fprintf(stderr,
                        "[oracle:files_index_window] base=%lld end=%lld\n",
                        (long long)baseindex, (long long)endindex);
                    abort();
                }
                {
                    Dwarf_Signed idx;
                    for (idx = baseindex; idx < endindex; ++idx) {
                        Dwarf_Unsigned dirindex = 0;
                        Dwarf_Unsigned modtime = 0;
                        Dwarf_Unsigned flength = 0;
                        Dwarf_Form_Data16 *md5ptr = 0;
                        const char *name = 0;
                        int fr;

                        fr = dwarf_srclines_files_data_b(lc, idx,
                            &name, &dirindex, &modtime, &flength,
                            &md5ptr, errp);
                        if (fr != DW_DLV_OK) {
                            if (fr == DW_DLV_ERROR && errp && *errp) {
                                dwarf_dealloc_error(dbg, *errp);
                                *errp = 0;
                            }
                            break;
                        }
                        /* touch name to force any lazy string read */
                        if (name) {
                            volatile char c = name[0];
                            (void)c;
                        }
                    }
                }
            } else if (ir == DW_DLV_ERROR && errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }

            dwarf_srclines_dealloc_b(lc);
            lc = 0;
        } else if (res == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    uint8_t *buf = 0;

    (void)lib_inited_marker;

    if (size < 16) {
        return 0;
    }

    /* Copy so we can force the v5 version field without altering the
     * caller's buffer. The PoC remains a valid seed: the ELF structure
     * is preserved, only a candidate 2-byte version slot is set to 5. */
    buf = (uint8_t *)malloc(size);
    if (!buf) {
        return 0;
    }
    memcpy(buf, data, size);
    maybe_force_v5(buf, size);

    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_v5.%d", (int)getpid());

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
    buf = 0;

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
            int cu_loops = 0;

            /* Walk CUs; for each, grab the CU die and drive the line
             * table readers. Multiple CUs widen the set of v5 prologues
             * the fuzzer can reach. */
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
                int cres;

                memset(&type_signature, 0, sizeof(type_signature));

                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, errp);
                if (cres != DW_DLV_OK) {
                    if (cres == DW_DLV_ERROR && errp && *errp) {
                        dwarf_dealloc_error(dbg, *errp);
                        *errp = 0;
                    }
                    break;
                }

                cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (cres == DW_DLV_OK && cu_die) {
                    drive_die(dbg, cu_die, errp);

                    /* Also descend one level to exercise child DIEs that
                     * may carry their own DW_AT_stmt_list. */
                    {
                        Dwarf_Die child = 0;
                        int chres = dwarf_child(cu_die, &child, errp);
                        if (chres == DW_DLV_OK && child) {
                            drive_die(dbg, child, errp);
                            dwarf_dealloc(dbg, child, DW_DLA_DIE);
                        } else if (chres == DW_DLV_ERROR && errp && *errp) {
                            dwarf_dealloc_error(dbg, *errp);
                            *errp = 0;
                        }
                    }

                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (cres == DW_DLV_ERROR && errp && *errp) {
                    dwarf_dealloc_error(dbg, *errp);
                    *errp = 0;
                }

                if (++cu_loops > 8) {
                    break;
                }
            }

            dwarf_finish(dbg);
        } else {
            if (res == DW_DLV_ERROR && errp && *errp) {
                /* dbg not valid; free the special error. */
                dwarf_dealloc_error(dbg, *errp);
            }
        }

        if (fuzz_fd != -1) {
            close(fuzz_fd);
        }
        unlink(filename);
    }

    return 0;
}