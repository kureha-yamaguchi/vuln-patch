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
 * H3 harness: DWARF5 line-table header overread in
 * _dwarf_read_line_table_header -> operandmismatch.
 *
 * We assemble a minimal ELF64 object in memory that contains:
 *   .debug_abbrev : a single abbrev, DW_TAG_compile_unit with
 *                   DW_AT_stmt_list / DW_FORM_sec_offset.
 *   .debug_info   : a DWARF5 CU header (unit_type=DW_UT_compile,
 *                   address_size, debug_abbrev_offset) + the DIE.
 *   .debug_line   : a DWARF5 line-table header (version=5) with
 *                   address_size, segment_selector_size, header_length,
 *                   and opcode_base carved from the fuzz bytes, with the
 *                   section deliberately truncated just after opcode_base.
 *
 * The fuzzer owns opcode_base, the directory/file format counts and
 * trailing bytes; libFuzzer mutations of the seed vary these.
 * We then drive dwarf_srcfiles AND the dwarf_srclines_b family
 * (a route no accepted harness takes) into the v5 header parse.
 */

static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
}
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}
static void put64(uint8_t *p, uint64_t v) {
    put32(p, (uint32_t)(v & 0xffffffffull));
    put32(p + 4, (uint32_t)(v >> 32));
}

/* Append bytes to a growing buffer. */
struct buf {
    uint8_t *d;
    size_t len;
    size_t cap;
};
static int bappend(struct buf *b, const uint8_t *src, size_t n) {
    if (b->len + n > b->cap) {
        size_t nc = (b->cap ? b->cap * 2 : 256);
        while (nc < b->len + n) nc *= 2;
        uint8_t *nd = (uint8_t *)realloc(b->d, nc);
        if (!nd) return -1;
        b->d = nd;
        b->cap = nc;
    }
    memcpy(b->d + b->len, src, n);
    b->len += n;
    return 0;
}
static int bbyte(struct buf *b, uint8_t v) { return bappend(b, &v, 1); }

/*
 * Build the .debug_line section, DWARF5 variant.
 * Controlling fields come from the fuzz payload.
 */
static int build_debug_line_v5(struct buf *out,
    const uint8_t *fz, size_t fzn) {
    /*
     * Carve controlling fields. Give the fuzzer the whole range:
     * do NOT clamp opcode_base etc. to "safe" values.
     */
    uint8_t address_size      = fzn > 0 ? fz[0] : 8;
    uint8_t seg_sel_size      = fzn > 1 ? fz[1] : 0;
    uint8_t min_inst_len      = fzn > 2 ? fz[2] : 1;
    uint8_t max_ops_per_inst  = fzn > 3 ? fz[3] : 1;
    uint8_t default_is_stmt   = fzn > 4 ? fz[4] : 1;
    uint8_t line_base         = fzn > 5 ? fz[5] : 0xfb;
    uint8_t line_range        = fzn > 6 ? fz[6] : 14;
    uint8_t opcode_base       = fzn > 7 ? fz[7] : 13; /* check_count = opcode_base-1 */
    /* header_length is 4 bytes (32-bit DWARF) carved from the fuzz bytes */
    uint32_t header_length;
    if (fzn >= 12) {
        header_length = (uint32_t)fz[8] | ((uint32_t)fz[9] << 8) |
            ((uint32_t)fz[10] << 16) | ((uint32_t)fz[11] << 24);
    } else {
        header_length = 0; /* unbounded-looking */
    }

    /* Remaining fuzz bytes become the trailing payload (std opcode
       lengths, dir/file format, etc.) - we deliberately keep this short
       so the section is truncated just after opcode_base. */
    const uint8_t *tail = (fzn > 12) ? fz + 12 : NULL;
    size_t tailn = (fzn > 12) ? fzn - 12 : 0;
    /* Keep the trailing region modest so the overread stays reachable. */
    if (tailn > 64) tailn = 64;

    struct buf body = {0};
    /* version */
    { uint8_t v[2]; put16(v, 5); if (bappend(&body, v, 2)) goto fail; }
    /* DWARF5: address_size, segment_selector_size before header_length */
    if (bbyte(&body, address_size)) goto fail;
    if (bbyte(&body, seg_sel_size)) goto fail;
    /* header_length (4 bytes, 32-bit DWARF) */
    { uint8_t v[4]; put32(v, header_length); if (bappend(&body, v, 4)) goto fail; }
    /* minimum_instruction_length */
    if (bbyte(&body, min_inst_len)) goto fail;
    /* v4/v5: maximum_operations_per_instruction */
    if (bbyte(&body, max_ops_per_inst)) goto fail;
    /* default_is_stmt */
    if (bbyte(&body, default_is_stmt)) goto fail;
    /* line_base */
    if (bbyte(&body, line_base)) goto fail;
    /* line_range */
    if (bbyte(&body, line_range)) goto fail;
    /* opcode_base -> check_count = opcode_base-1 standard_opcode_lengths */
    if (bbyte(&body, opcode_base)) goto fail;
    /* Trailing bytes (standard opcode lengths / dir-file format).
       Deliberately possibly too short: that is what makes
       operandmismatch read past line_ptr_end. */
    if (tailn) {
        if (bappend(&body, tail, tailn)) goto fail;
    }

    /* unit_length prefix (32-bit DWARF) = length of everything after it */
    {
        uint8_t ul[4];
        put32(ul, (uint32_t)body.len);
        if (bappend(out, ul, 4)) { free(body.d); return -1; }
    }
    if (bappend(out, body.d, body.len)) { free(body.d); return -1; }
    free(body.d);
    return 0;
fail:
    free(body.d);
    return -1;
}

/* Build .debug_abbrev: one abbrev for DW_TAG_compile_unit. */
static int build_debug_abbrev(struct buf *out) {
    /* abbrev code 1 */
    if (bbyte(out, 1)) return -1;
    /* DW_TAG_compile_unit = 0x11 */
    if (bbyte(out, 0x11)) return -1;
    /* DW_CHILDREN_no = 0 */
    if (bbyte(out, 0)) return -1;
    /* attr: DW_AT_stmt_list (0x10), form DW_FORM_sec_offset (0x17) */
    if (bbyte(out, 0x10)) return -1;
    if (bbyte(out, 0x17)) return -1;
    /* end of attrs */
    if (bbyte(out, 0)) return -1;
    if (bbyte(out, 0)) return -1;
    /* end of abbrevs */
    if (bbyte(out, 0)) return -1;
    return 0;
}

/* Build .debug_info DWARF5 CU with DW_AT_stmt_list -> offset 0. */
static int build_debug_info(struct buf *out, uint8_t address_size) {
    struct buf body = {0};
    /* DWARF5 CU header after unit_length:
         version (2), unit_type (1), address_size (1),
         debug_abbrev_offset (4). */
    { uint8_t v[2]; put16(v, 5); if (bappend(&body, v, 2)) goto fail; }
    if (bbyte(&body, 0x01)) goto fail; /* DW_UT_compile */
    if (bbyte(&body, address_size ? address_size : 8)) goto fail;
    { uint8_t v[4]; put32(v, 0); if (bappend(&body, v, 4)) goto fail; } /* abbrev offset */
    /* DIE: abbrev code 1, then DW_AT_stmt_list value (sec_offset = 0) */
    if (bbyte(&body, 1)) goto fail;
    { uint8_t v[4]; put32(v, 0); if (bappend(&body, v, 4)) goto fail; }

    {
        uint8_t ul[4];
        put32(ul, (uint32_t)body.len);
        if (bappend(out, ul, 4)) { free(body.d); return -1; }
    }
    if (bappend(out, body.d, body.len)) { free(body.d); return -1; }
    free(body.d);
    return 0;
fail:
    free(body.d);
    return -1;
}

/*
 * Assemble a minimal ELF64 with the three sections plus .shstrtab.
 * Returns malloc'd buffer in *out_data / *out_len.
 */
#define NSEC 5 /* NULL, .debug_abbrev, .debug_info, .debug_line, .shstrtab */

static int build_elf(const uint8_t *fz, size_t fzn,
    uint8_t **out_data, size_t *out_len) {
    uint8_t address_size = fzn > 0 ? fz[0] : 8;

    struct buf abbrev = {0};
    struct buf info = {0};
    struct buf line = {0};
    if (build_debug_abbrev(&abbrev)) goto fail;
    if (build_debug_info(&info, address_size)) goto fail;
    if (build_debug_line_v5(&line, fz, fzn)) goto fail;

    /* section name string table */
    const char shstr[] = "\0.debug_abbrev\0.debug_info\0.debug_line\0.shstrtab\0";
    size_t shstr_len = sizeof(shstr); /* includes the trailing NUL */
    /* offsets within shstr */
    size_t off_abbrev = 1;
    size_t off_info   = 1 + strlen(".debug_abbrev") + 1;
    size_t off_line   = off_info + strlen(".debug_info") + 1;
    size_t off_shstr  = off_line + strlen(".debug_line") + 1;

    size_t ehsize = 64;
    size_t shentsize = 64;

    /* Layout: ehdr | abbrev | info | line | shstrtab | shdrs */
    size_t cur = ehsize;
    size_t off_abbrev_data = cur; cur += abbrev.len;
    size_t off_info_data   = cur; cur += info.len;
    size_t off_line_data   = cur; cur += line.len;
    size_t off_shstr_data  = cur; cur += shstr_len;
    /* align shdrs to 8 */
    while (cur % 8) cur++;
    size_t off_shdrs = cur;
    size_t total = off_shdrs + NSEC * shentsize;

    uint8_t *elf = (uint8_t *)calloc(1, total);
    if (!elf) goto fail;

    /* ELF header */
    elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 2;    /* ELFCLASS64 */
    elf[5] = 1;    /* ELFDATA2LSB */
    elf[6] = 1;    /* EV_CURRENT */
    put16(elf + 16, 1);   /* e_type = ET_REL */
    put16(elf + 18, 0x3e);/* e_machine = x86-64 */
    put32(elf + 20, 1);   /* e_version */
    put64(elf + 24, 0);   /* e_entry */
    put64(elf + 32, 0);   /* e_phoff */
    put64(elf + 40, off_shdrs); /* e_shoff */
    put32(elf + 48, 0);   /* e_flags */
    put16(elf + 52, (uint16_t)ehsize);     /* e_ehsize */
    put16(elf + 54, 0);                    /* e_phentsize */
    put16(elf + 56, 0);                    /* e_phnum */
    put16(elf + 58, (uint16_t)shentsize);  /* e_shentsize */
    put16(elf + 60, NSEC);                 /* e_shnum */
    put16(elf + 62, NSEC - 1);             /* e_shstrndx */

    /* section data */
    memcpy(elf + off_abbrev_data, abbrev.d, abbrev.len);
    memcpy(elf + off_info_data, info.d, info.len);
    memcpy(elf + off_line_data, line.d, line.len);
    memcpy(elf + off_shstr_data, shstr, shstr_len);

    /* section headers */
    uint8_t *sh = elf + off_shdrs;
    /* [0] NULL section - already zero */

    /* helper to fill one shdr */
    #define FILL_SH(idx, name_off, type, off, sz) do {               \
        uint8_t *s = sh + (idx) * shentsize;                         \
        put32(s + 0, (uint32_t)(name_off)); /* sh_name */            \
        put32(s + 4, (uint32_t)(type));     /* sh_type = PROGBITS=1*/\
        put64(s + 8, 0);                    /* sh_flags */           \
        put64(s + 16, 0);                   /* sh_addr */            \
        put64(s + 24, (uint64_t)(off));     /* sh_offset */          \
        put64(s + 32, (uint64_t)(sz));      /* sh_size */            \
        put32(s + 40, 0);                   /* sh_link */            \
        put32(s + 44, 0);                   /* sh_info */            \
        put64(s + 48, 1);                   /* sh_addralign */       \
        put64(s + 56, 0);                   /* sh_entsize */         \
    } while (0)

    FILL_SH(1, off_abbrev, 1 /*SHT_PROGBITS*/, off_abbrev_data, abbrev.len);
    FILL_SH(2, off_info,   1, off_info_data,   info.len);
    FILL_SH(3, off_line,   1, off_line_data,   line.len);
    FILL_SH(4, off_shstr,  3 /*SHT_STRTAB*/,   off_shstr_data,  shstr_len);
    #undef FILL_SH

    free(abbrev.d);
    free(info.d);
    free(line.d);

    *out_data = elf;
    *out_len = total;
    return 0;
fail:
    free(abbrev.d);
    free(info.d);
    free(line.d);
    return -1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Build a DWARF5 ELF container from the fuzz bytes. */
    uint8_t *elf = NULL;
    size_t elflen = 0;
    if (build_elf(data, size, &elf, &elflen) != 0) {
        return 0;
    }

    /* Write to a temp file (same bytes-to-API mapping style as the
       reference harness, which uses dwarf_init on a file). */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h3.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        free(elf);
        return 0;
    }
    fwrite(elf, elflen, 1, fp);
    fclose(fp);
    free(elf);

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
        Dwarf_Die cu_die = 0;
        static const Dwarf_Sig8 zerosignature;

        type_signature = zerosignature;

        res = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, errp);

        if (res == DW_DLV_OK) {
            res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (res == DW_DLV_OK && cu_die) {
                /*
                 * ROUTE A (sibling API not used by accepted harnesses):
                 * dwarf_srclines_b -> _dwarf_internal_srclines ->
                 * _dwarf_read_line_table_header, DWARF5 branch.
                 * This is the H1/H3 path the dwarf_srcfiles-only crash
                 * does not represent, and it drives the v5 header parse
                 * BEFORE we touch dwarf_srcfiles.
                 */
                {
                    Dwarf_Unsigned lversion = 0;
                    Dwarf_Small table_count = 0;
                    Dwarf_Line_Context lcontext = 0;
                    Dwarf_Error lerr = 0;
                    int sres = dwarf_srclines_b(cu_die, &lversion,
                        &table_count, &lcontext, &lerr);
                    if (sres == DW_DLV_OK && lcontext) {
                        Dwarf_Line *linebuf = 0;
                        Dwarf_Signed linecount = 0;
                        Dwarf_Error ferr = 0;
                        int fres = dwarf_srclines_from_linecontext(
                            lcontext, &linebuf, &linecount, &ferr);
                        if (fres == DW_DLV_ERROR && ferr) {
                            dwarf_dealloc_error(dbg, ferr);
                        }
                        dwarf_srclines_dealloc_b(lcontext);
                    } else {
                        if (sres == DW_DLV_ERROR && lerr) {
                            dwarf_dealloc_error(dbg, lerr);
                        }
                    }
                }

                /*
                 * ROUTE B (the anchored site): dwarf_srcfiles ->
                 * _dwarf_read_line_table_header, DWARF5 branch,
                 * reproduces the known call site but through a v5 header
                 * we constructed, so on the fixed build this runs clean
                 * and the fuzzer explores the v5 territory.
                 */
                {
                    Dwarf_Signed count = 0;
                    char **srcfiles = 0;
                    Dwarf_Error serr = 0;
                    int sfres = dwarf_srcfiles(cu_die, &srcfiles, &count, &serr);
                    if (sfres == DW_DLV_OK) {
                        Dwarf_Signed i;
                        for (i = 0; i < count; ++i) {
                            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                        }
                        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
                    } else if (sfres == DW_DLV_ERROR && serr) {
                        dwarf_dealloc_error(dbg, serr);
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
    } else if (res == DW_DLV_ERROR && error) {
        dwarf_dealloc_error(dbg, error);
        error = 0;
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}