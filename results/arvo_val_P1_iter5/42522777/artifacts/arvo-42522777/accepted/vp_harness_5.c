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
 * H5: reach operandmismatch via dwarf_srcfiles on an ELF whose
 * .debug_line version == 4 (DWARF v4 layout includes the
 * maximum_operations_per_instruction byte before the opcode table).
 *
 * We synthesize a tiny ELF64 container with:
 *   - .debug_abbrev : one abbrev (compile_unit, DW_AT_stmt_list data4)
 *   - .debug_info   : one CU pointing stmt_list -> offset 0 in .debug_line
 *   - .debug_line   : a v4 line-table header whose standard_opcode_lengths
 *                     count + bytes are carved from the fuzz input, so the
 *                     fuzzer owns check_count and the table contents that
 *                     feed operandmismatch.
 *
 * The off-by-one / wrong-buffer bounds test in operandmismatch is reached
 * regardless of whether the opcode table physically fits, because the
 * caller trusts opcode_base-1 as check_count without validating against
 * remaining section bytes.
 */

/* ---- little helpers to append bytes to a growable buffer ---- */
struct buf {
    unsigned char *d;
    size_t len;
    size_t cap;
};

static void bput(struct buf *b, const void *p, size_t n) {
    if (b->len + n > b->cap) {
        size_t nc = (b->cap ? b->cap * 2 : 256);
        while (nc < b->len + n) nc *= 2;
        unsigned char *nd = (unsigned char *)realloc(b->d, nc);
        if (!nd) return;
        b->d = nd;
        b->cap = nc;
    }
    memcpy(b->d + b->len, p, n);
    b->len += n;
}
static void bu8(struct buf *b, unsigned v) { unsigned char c = (unsigned char)v; bput(b, &c, 1); }
static void bu16(struct buf *b, unsigned v) { unsigned char c[2] = {(unsigned char)v,(unsigned char)(v>>8)}; bput(b,c,2); }
static void bu32(struct buf *b, unsigned v) {
    unsigned char c[4] = {(unsigned char)v,(unsigned char)(v>>8),(unsigned char)(v>>16),(unsigned char)(v>>24)};
    bput(b,c,4);
}
static void bu64(struct buf *b, unsigned long long v) {
    unsigned char c[8];
    for (int i=0;i<8;i++) c[i]=(unsigned char)(v>>(8*i));
    bput(b,c,8);
}

/* ---- build the .debug_line v4 section, fuzzer-controlled fields ---- */
static void build_debug_line_v4(struct buf *dl, const uint8_t *data, size_t size) {
    /* opcode_base-1 == check_count; carve from input */
    unsigned opcode_base = 1;
    if (size >= 1) opcode_base = data[0];        /* full fuzzer range, no clamp */
    if (opcode_base == 0) opcode_base = 1;       /* avoid trivial no-op only */

    unsigned std_count = opcode_base ? (opcode_base - 1) : 0;

    /* minimum_instruction_length */
    unsigned min_inst = (size >= 2) ? data[1] : 1;
    /* maximum_operations_per_instruction (v4-specific) */
    unsigned max_ops = (size >= 3) ? data[3] : 1;
    /* default_is_stmt */
    unsigned def_is_stmt = (size >= 4) ? (data[4] & 1) : 1;
    /* line_base (signed byte) */
    unsigned line_base = (size >= 5) ? data[5] : 0xFB;
    /* line_range */
    unsigned line_range = (size >= 6) ? data[6] : 1;

    /* We will emit standard_opcode_lengths bytes from the tail of input.
       The fuzzer may provide FEWER bytes than std_count implies; that is the
       point: we still declare std_count large so the reader's loop trusts it. */
    const uint8_t *tail = (size > 8) ? data + 8 : data;
    size_t tail_len = (size > 8) ? size - 8 : 0;

    /* Assemble the line-program header body (after the unit_length field). */
    struct buf body = {0};
    bu16(&body, 4);                 /* version = 4  <-- selects v4 branch */
    /* prologue_length placeholder; fill after we know body-after-prologue */
    size_t prologue_len_pos = body.len;
    bu32(&body, 0);                 /* header_length / prologue_length (fix later) */
    size_t prologue_start = body.len;

    bu8(&body, min_inst);
    bu8(&body, max_ops);            /* v4 field */
    bu8(&body, def_is_stmt);
    bu8(&body, line_base);
    bu8(&body, line_range);
    bu8(&body, opcode_base);

    /* standard_opcode_lengths: write std_count bytes, sourced from tail.
       If tail is short, wrap/repeat so the declared count exceeds what a
       naive bounds check would accept. */
    for (unsigned i = 0; i < std_count; i++) {
        unsigned v = tail_len ? tail[i % tail_len] : 0;
        bu8(&body, v);
    }

    /* include_directories: empty (single terminating NUL) */
    bu8(&body, 0);

    /* file_names: one entry so srcfiles has something, then terminator */
    bput(&body, "a", 1);
    bu8(&body, 0);                  /* NUL terminate name "a" */
    bu8(&body, 0);                  /* dir index (uleb) */
    bu8(&body, 0);                  /* mtime (uleb) */
    bu8(&body, 0);                  /* length (uleb) */
    bu8(&body, 0);                  /* file_names terminator */

    /* a trivial line program body (not strictly needed for srcfiles) */
    bu8(&body, 0); bu8(&body, 1); bu8(&body, 1); /* DW_LNE_end_sequence */

    /* Fix up prologue_length = bytes from prologue_start to end of body. */
    unsigned plen = (unsigned)(body.len - prologue_start);
    body.d[prologue_len_pos + 0] = (unsigned char)(plen);
    body.d[prologue_len_pos + 1] = (unsigned char)(plen >> 8);
    body.d[prologue_len_pos + 2] = (unsigned char)(plen >> 16);
    body.d[prologue_len_pos + 3] = (unsigned char)(plen >> 24);

    /* unit_length prefix (32-bit) = size of body. Let the fuzzer optionally
       corrupt this via byte 7 toggling to shrink/grow it (sibling: total_length
       vs section size mismatch). */
    unsigned unit_length = (unsigned)body.len;
    if (size >= 8 && (data[7] & 1)) {
        /* perturb total_length by a carved delta to stress bounds checks */
        unsigned delta = data[2];
        unit_length += delta;        /* may exceed section -> over-read path */
    }

    bu32(dl, unit_length);
    bput(dl, body.d, body.len);
    free(body.d);
}

/* ---- build .debug_abbrev ---- */
static void build_debug_abbrev(struct buf *ab) {
    /* abbrev code 1 */
    bu8(ab, 1);                     /* abbrev number */
    bu8(ab, 0x11);                  /* DW_TAG_compile_unit */
    bu8(ab, 1);                     /* DW_CHILDREN_yes */
    /* DW_AT_stmt_list , DW_FORM_data4 */
    bu8(ab, 0x10);                  /* DW_AT_stmt_list */
    bu8(ab, 0x06);                  /* DW_FORM_data4 */
    /* DW_AT_name , DW_FORM_string */
    bu8(ab, 0x03);                  /* DW_AT_name */
    bu8(ab, 0x08);                  /* DW_FORM_string */
    /* end of attrs */
    bu8(ab, 0); bu8(ab, 0);
    /* end of abbrevs */
    bu8(ab, 0);
}

/* ---- build .debug_info CU (DWARF v4) ---- */
static void build_debug_info(struct buf *di) {
    struct buf body = {0};
    bu16(&body, 4);                 /* CU version 4 */
    bu32(&body, 0);                 /* debug_abbrev_offset */
    bu8(&body, 8);                  /* address_size */

    /* the single DIE: abbrev code 1 */
    bu8(&body, 1);                  /* abbrev number */
    bu32(&body, 0);                 /* DW_AT_stmt_list = offset 0 in .debug_line */
    bput(&body, "cu", 2);           /* DW_AT_name "cu" */
    bu8(&body, 0);                  /* NUL */
    /* terminate children */
    bu8(&body, 0);

    unsigned unit_length = (unsigned)body.len;
    bu32(di, unit_length);
    bput(di, body.d, body.len);
    free(body.d);
}

/* ---- ELF64 assembly with a small section table ---- */

#define NUM_SECTIONS 5   /* NULL, .debug_abbrev, .debug_info, .debug_line, .shstrtab */

static unsigned char *build_elf(const uint8_t *data, size_t size, size_t *out_len) {
    struct buf abbrev = {0}, info = {0}, line = {0};
    build_debug_abbrev(&abbrev);
    build_debug_info(&info);
    build_debug_line_v4(&line, data, size);

    /* section name string table */
    struct buf shstr = {0};
    bu8(&shstr, 0);                 /* index 0 : empty */
    unsigned off_abbrev = (unsigned)shstr.len; bput(&shstr, ".debug_abbrev", 14);
    unsigned off_info   = (unsigned)shstr.len; bput(&shstr, ".debug_info", 12);
    unsigned off_line   = (unsigned)shstr.len; bput(&shstr, ".debug_line", 12);
    unsigned off_shstr  = (unsigned)shstr.len; bput(&shstr, ".shstrtab", 10);

    const unsigned ehsize = 64;
    const unsigned shentsize = 64;

    /* layout section data after ELF header */
    unsigned pos = ehsize;
    unsigned abbrev_off = pos; pos += (unsigned)abbrev.len;
    unsigned info_off   = pos; pos += (unsigned)info.len;
    unsigned line_off   = pos; pos += (unsigned)line.len;
    unsigned shstr_off  = pos; pos += (unsigned)shstr.len;
    /* align section header table to 8 */
    while (pos % 8) pos++;
    unsigned shoff = pos;

    struct buf out = {0};

    /* ELF header (64) */
    unsigned char e_ident[16] = {0x7f,'E','L','F',2,1,1,0,0,0,0,0,0,0,0,0};
    bput(&out, e_ident, 16);
    bu16(&out, 1);        /* e_type = ET_REL */
    bu16(&out, 0x3e);     /* e_machine = x86_64 */
    bu32(&out, 1);        /* e_version */
    bu64(&out, 0);        /* e_entry */
    bu64(&out, 0);        /* e_phoff */
    bu64(&out, shoff);    /* e_shoff */
    bu32(&out, 0);        /* e_flags */
    bu16(&out, ehsize);   /* e_ehsize */
    bu16(&out, 0);        /* e_phentsize */
    bu16(&out, 0);        /* e_phnum */
    bu16(&out, shentsize);/* e_shentsize */
    bu16(&out, NUM_SECTIONS); /* e_shnum */
    bu16(&out, NUM_SECTIONS-1);/* e_shstrndx */

    /* section data */
    bput(&out, abbrev.d, abbrev.len);
    bput(&out, info.d, info.len);
    bput(&out, line.d, line.len);
    bput(&out, shstr.d, shstr.len);
    while (out.len % 8) bu8(&out, 0);

    /* section headers */
    /* SHT_NULL */
    for (int i=0;i<64;i++) bu8(&out,0);

    /* helper to emit a PROGBITS section header */
    #define SH(name_off, type, offset, sz) do { \
        bu32(&out, (name_off)); \
        bu32(&out, (type));     \
        bu64(&out, 0);          /* flags */ \
        bu64(&out, 0);          /* addr */ \
        bu64(&out, (offset));   \
        bu64(&out, (sz));       \
        bu32(&out, 0);          /* link */ \
        bu32(&out, 0);          /* info */ \
        bu64(&out, 1);          /* addralign */ \
        bu64(&out, 0);          /* entsize */ \
    } while (0)

    SH(off_abbrev, 1 /*PROGBITS*/, abbrev_off, abbrev.len);
    SH(off_info,   1,              info_off,   info.len);
    SH(off_line,   1,              line_off,   line.len);
    SH(off_shstr,  3 /*STRTAB*/,   shstr_off,  shstr.len);
    #undef SH

    free(abbrev.d); free(info.d); free(line.d); free(shstr.d);

    *out_len = out.len;
    return out.d;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need a few control bytes to shape the v4 header. */
    if (size < 4) return 0;

    size_t elf_len = 0;
    unsigned char *elf = build_elf(data, size, &elf_len);
    if (!elf || elf_len == 0) {
        free(elf);
        return 0;
    }

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_v4.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(elf); return 0; }
    fwrite(elf, 1, elf_len, fp);
    fclose(fp);
    free(elf);

    int fd = open(filename, O_RDONLY);
    if (fd < 0) { unlink(filename); return 0; }

    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    int res = dwarf_init_b(fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, &error);
    if (res != DW_DLV_OK) {
        if (error) dwarf_dealloc_error(dbg, error);
        dwarf_finish(dbg);
        close(fd);
        unlink(filename);
        return 0;
    }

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
    memset(&type_signature, 0, sizeof(type_signature));

    res = dwarf_next_cu_header_d(
        dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
        &address_size, &length_size, &extension_size, &type_signature,
        &typeoffset, &next_cu_header_offset, &header_cu_type, &error);
    if (res != DW_DLV_OK) {
        if (error) dwarf_dealloc_error(dbg, error);
        dwarf_finish(dbg);
        close(fd);
        unlink(filename);
        return 0;
    }

    Dwarf_Die cu_die = 0;
    res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
    if (res != DW_DLV_OK) {
        if (error) dwarf_dealloc_error(dbg, error);
        dwarf_finish(dbg);
        close(fd);
        unlink(filename);
        return 0;
    }

    /* ---- NEW ROUTE: drive the die through dwarf_srclines_b and
       dwarf_srclines_files_indexes on a fresh line context BEFORE the
       anchored dwarf_srcfiles. This exercises _dwarf_internal_srclines ->
       _dwarf_read_line_table_header -> operandmismatch via a different
       public entry than the PoC's dwarf_srcfiles path, and touches
       dwarf_srclines_files_indexes which no accepted route drove to a crash. */
    {
        Dwarf_Unsigned lversion = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context lcontext = 0;
        int sres = dwarf_srclines_b(cu_die, &lversion, &table_count,
            &lcontext, &error);
        if (sres == DW_DLV_OK && lcontext) {
            Dwarf_Signed baseindex = 0, file_count = 0, endindex = 0;
            dwarf_srclines_files_indexes(lcontext, &baseindex,
                &file_count, &endindex, &error);
            dwarf_srclines_dealloc_b(lcontext);
        } else {
            if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
        }
    }

    /* Walk any children to vary the DIE state the anchored call sees. */
    {
        Dwarf_Die child = 0;
        int cres = dwarf_child(cu_die, &child, &error);
        if (cres == DW_DLV_OK && child) {
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else {
            if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
        }
    }

    /* ---- ANCHOR: the PoC's own faulting call. ---- */
    {
        Dwarf_Signed count1 = -1;
        char **srcfiles1 = 0;
        int r1 = dwarf_srcfiles(cu_die, &srcfiles1, &count1, &error);
        if (r1 == DW_DLV_OK) {
            /* Metamorphic / idempotence oracle: a second identical call on
               the same DIE must report the same count. The library does not
               cache srcfiles across calls, but a correct re-parse of the
               same bytes must agree. A disagreement means the parse is
               nondeterministic over trusted-but-unvalidated counts. */
            Dwarf_Error e2 = 0;
            Dwarf_Signed count2 = -1;
            char **srcfiles2 = 0;
            int r2 = dwarf_srcfiles(cu_die, &srcfiles2, &count2, &e2);

            if (r2 == DW_DLV_OK && count1 != count2) {
                fprintf(stderr,
                    "[oracle:srcfiles-idempotence] count1=%lld count2=%lld\n",
                    (long long)count1, (long long)count2);
                abort();
            }

            if (r2 == DW_DLV_OK) {
                for (Dwarf_Signed i = 0; i < count2; ++i)
                    dwarf_dealloc(dbg, srcfiles2[i], DW_DLA_STRING);
                dwarf_dealloc(dbg, srcfiles2, DW_DLA_LIST);
            } else {
                if (e2) dwarf_dealloc_error(dbg, e2);
            }

            for (Dwarf_Signed i = 0; i < count1; ++i)
                dwarf_dealloc(dbg, srcfiles1[i], DW_DLA_STRING);
            dwarf_dealloc(dbg, srcfiles1, DW_DLA_LIST);
        } else {
            if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
        }
    }

    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
    dwarf_finish(dbg);
    close(fd);
    unlink(filename);
    return 0;
}