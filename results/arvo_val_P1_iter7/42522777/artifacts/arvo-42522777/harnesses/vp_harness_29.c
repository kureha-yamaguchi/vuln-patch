/* Copyright 2021 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/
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
 * H4 harness: experimental two-level line table (version 0xf006).
 *
 * Anchor: keep the reference harness's exact byte-to-API mapping.
 * The PoC bytes are written verbatim to a temp file, opened, and
 * driven through dwarf_init_b / dwarf_next_cu_header_d / dwarf_siblingof_b
 * and then into dwarf_srcfiles on the CU DIE (same route that crashes
 * operandmismatch) -- so the recorded PoC still triggers the known site.
 *
 * Exploration: we additionally produce a MUTATED copy of the input in
 * which, if a recognizable ELF .debug_line region can be located, the
 * line-table version field is forced to the experimental 0xf006 value.
 * This nudges the fuzzer's descendants of the PoC toward the DWARF5/
 * experimental two-level header branch of _dwarf_read_line_table_header,
 * which consumes extra fields (logicals/actuals offsets, subprogram
 * table) and shifts opcode_base -- a different field layout reaching the
 * same unbounded operandmismatch call site.
 *
 * We drive BOTH the mutated-dialect copy (real work on the new route)
 * and the unmodified PoC copy (anchor) through the public API. The
 * mutation is a best-effort scan; when no .debug_line section is found
 * the mutated copy is identical to the original and we still exercise
 * the anchor.
 *
 * New public-API route (not in the already-called set):
 *   dwarf_srclines_files_indexes is called on a successfully-built
 *   line context to open a route the earlier harnesses in this set did
 *   not take, before the anchored dwarf_srcfiles call reproduces the
 *   header-parse path.
 */

static void run_one_file(const char *filename)
{
    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = &error;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        return;
    }
    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        close(fuzz_fd);
        return;
    }

    {
        Dwarf_Bool is_info = 0;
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
        static const Dwarf_Sig8 zerosignature;

        type_signature = zerosignature;
        res = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp,
            &abbrev_offset, &address_size, &length_size,
            &extension_size, &type_signature, &typeoffset,
            &next_cu_header_offset, &header_cu_type, errp);
        if (res == DW_DLV_OK) {
            res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (res == DW_DLV_OK) {
                /*
                 * New route first: build a line context and probe the
                 * files-index accessor (dwarf_srclines_files_indexes,
                 * not called by the accepted harnesses as a route into
                 * this region). dwarf_srclines_b drives
                 * _dwarf_internal_srclines -> _dwarf_read_line_table_header
                 * -> operandmismatch via the experimental/5 header
                 * branch when the mutated copy forced version 0xf006.
                 */
                Dwarf_Unsigned version = 0;
                Dwarf_Small table_count = 0;
                Dwarf_Line_Context lcontext = 0;
                int sres = dwarf_srclines_b(cu_die, &version,
                    &table_count, &lcontext, errp);
                if (sres == DW_DLV_OK && lcontext) {
                    Dwarf_Signed baseindex = 0;
                    Dwarf_Signed file_count = 0;
                    Dwarf_Signed endindex = 0;
                    dwarf_srclines_files_indexes(lcontext, &baseindex,
                        &file_count, &endindex, errp);
                    dwarf_srclines_dealloc_b(lcontext);
                    lcontext = 0;
                } else if (sres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }

                /*
                 * Anchor: the exact call the reference harness makes,
                 * driving the header parse and operandmismatch directly.
                 */
                {
                    Dwarf_Signed count = 0;
                    char **srcfiles = 0;
                    int fr = dwarf_srcfiles(cu_die, &srcfiles, &count,
                        errp);
                    if (fr == DW_DLV_OK) {
                        Dwarf_Signed i = 0;
                        for (i = 0; i < count; ++i) {
                            dwarf_dealloc(dbg, srcfiles[i],
                                DW_DLA_STRING);
                        }
                        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
                    } else if (fr == DW_DLV_ERROR && error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                }

                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            } else if (res == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        } else if (res == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
}

/*
 * Best-effort scan of a little-endian ELF64 image to find the
 * .debug_line section and force its line-table version field to the
 * experimental two-level value 0xf006. This only rewrites the version
 * half when a .debug_line section with a sane 32-bit unit_length is
 * located; otherwise the buffer is left unchanged. All decisions are
 * driven by file bytes so the fuzzer owns the controlling fields.
 */
static void mutate_to_experimental(uint8_t *buf, size_t size)
{
    uint64_t e_shoff;
    uint16_t e_shentsize, e_shnum, e_shstrndx;
    uint64_t shstr_off;
    size_t i;

    if (size < 64) {
        return;
    }
    /* ELF magic + 64-bit, little-endian class/data */
    if (!(buf[0] == 0x7f && buf[1] == 'E' && buf[2] == 'L' &&
          buf[3] == 'F')) {
        return;
    }
    if (buf[4] != 2 /*ELFCLASS64*/ || buf[5] != 1 /*little endian*/) {
        return;
    }

    memcpy(&e_shoff, buf + 0x28, 8);
    memcpy(&e_shentsize, buf + 0x3a, 2);
    memcpy(&e_shnum, buf + 0x3c, 2);
    memcpy(&e_shstrndx, buf + 0x3e, 2);

    if (e_shentsize < 64 || e_shnum == 0) {
        return;
    }
    if (e_shoff == 0 || e_shoff > size) {
        return;
    }
    if ((uint64_t)e_shentsize * (uint64_t)e_shnum >
        (uint64_t)(size - e_shoff)) {
        return;
    }
    if (e_shstrndx >= e_shnum) {
        return;
    }

    /* locate the section header string table */
    {
        uint64_t stroff = e_shoff + (uint64_t)e_shstrndx * e_shentsize;
        if (stroff + 64 > size) {
            return;
        }
        memcpy(&shstr_off, buf + stroff + 0x18, 8); /* sh_offset */
    }
    if (shstr_off >= size) {
        return;
    }

    for (i = 0; i < e_shnum; ++i) {
        uint64_t shdr = e_shoff + (uint64_t)i * e_shentsize;
        uint32_t sh_name;
        uint64_t sh_offset, sh_size;
        const char *nm;
        size_t nameoff;

        if (shdr + 64 > size) {
            break;
        }
        memcpy(&sh_name, buf + shdr + 0x00, 4);
        memcpy(&sh_offset, buf + shdr + 0x18, 8);
        memcpy(&sh_size, buf + shdr + 0x20, 8);

        nameoff = (size_t)shstr_off + (size_t)sh_name;
        if (nameoff >= size) {
            continue;
        }
        nm = (const char *)(buf + nameoff);
        /* bounded compare against ".debug_line" */
        {
            const char *want = ".debug_line";
            size_t avail = size - nameoff;
            size_t wl = 11; /* strlen(".debug_line") */
            if (avail <= wl) {
                continue;
            }
            if (memcmp(nm, want, wl) != 0 || nm[wl] != '\0') {
                continue;
            }
        }

        /* Found .debug_line. Force the version field of the first unit. */
        if (sh_offset + 6 > size || sh_size < 6) {
            continue;
        }
        {
            /* unit_length is 4 bytes (32-bit DWARF); version follows. */
            uint32_t unit_len;
            memcpy(&unit_len, buf + sh_offset, 4);
            if (unit_len == 0xffffffffu) {
                /* 64-bit form: length(4)+len(8), version at +12 */
                if (sh_offset + 14 > size) {
                    continue;
                }
                buf[sh_offset + 12] = 0x06;
                buf[sh_offset + 13] = 0xf0;
            } else {
                /* version at +4 */
                buf[sh_offset + 4] = 0x06;
                buf[sh_offset + 5] = 0xf0;
            }
        }
        /* only the first .debug_line unit is rewritten */
        break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char fn_anchor[256];
    char fn_mut[256];
    FILE *fp;
    uint8_t *mut = 0;

    if (size == 0) {
        return 0;
    }

    /* ---- Anchor copy: verbatim PoC bytes, exact reference mapping. ---- */
    snprintf(fn_anchor, sizeof(fn_anchor), "/tmp/libfuzzer_a.%d",
        (int)getpid());
    fp = fopen(fn_anchor, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, 1, size, fp);
    fclose(fp);

    /* ---- Mutated copy: experimental 0xf006 line-table dialect. ---- */
    mut = (uint8_t *)malloc(size);
    if (mut) {
        memcpy(mut, data, size);
        mutate_to_experimental(mut, size);

        snprintf(fn_mut, sizeof(fn_mut), "/tmp/libfuzzer_m.%d",
            (int)getpid());
        fp = fopen(fn_mut, "wb");
        if (fp) {
            fwrite(mut, 1, size, fp);
            fclose(fp);
            /* Drive the new (experimental two-level) dialect first. */
            run_one_file(fn_mut);
            unlink(fn_mut);
        }
        free(mut);
    }

    /* Then drive the unmodified PoC through the anchored call site. */
    run_one_file(fn_anchor);
    unlink(fn_anchor);

    return 0;
}