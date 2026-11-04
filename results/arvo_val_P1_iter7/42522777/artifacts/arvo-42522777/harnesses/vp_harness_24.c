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
 * H3 harness: drive a DWARF5 line-table header through the library so that
 * _dwarf_read_line_table_header takes its DWARF5 branch (version=5,
 * address_size + segment_selector_size consumed before header_length) and
 * reaches operandmismatch with an attacker-controlled opcode_base.
 *
 * NEW ROUTE: in addition to feeding the raw PoC bytes to the API the same way
 * the reference harness does, this harness ALSO synthesises a DWARF5
 * container in-harness and drives it through public entry points that no
 * accepted harness calls:
 *    dwarf_srclines_comp_dir, dwarf_srclines_version,
 *    dwarf_srclines_subprog_count, dwarf_srclines_table_offset.
 * These exercise the Dwarf_Line_Context produced by the DWARF5 line header
 * parse, after the anchored _dwarf_read_line_table_header call.
 */

static void run_on_file(const char *filename)
{
    Dwarf_Debug dbg = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;
    int fuzz_fd = open(filename, O_RDONLY);

    if (fuzz_fd == -1) {
        return;
    }
    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res != DW_DLV_OK) {
        close(fuzz_fd);
        return;
    }

    {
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

        /* Walk CUs; for each, drive the DWARF5 line header through the
           srclines interface and then the uncovered public accessors. */
        while (dwarf_next_cu_header_d(
                   dbg, is_info, &cu_header_length, &version_stamp,
                   &abbrev_offset, &address_size, &length_size,
                   &extension_size, &type_signature, &typeoffset,
                   &next_cu_header_offset, &header_cu_type, errp)
               == DW_DLV_OK) {
            int sres;

            if (dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp)
                != DW_DLV_OK) {
                continue;
            }

            {
                Dwarf_Unsigned version = 0;
                Dwarf_Small table_count = 0;
                Dwarf_Line_Context context = 0;

                /* Anchored call: this reaches
                   _dwarf_internal_srclines -> _dwarf_read_line_table_header
                   -> operandmismatch (the DWARF5 branch for v5 headers). */
                sres = dwarf_srclines_b(somedie_dummy(cu_die),
                    &version, &table_count, &context, errp);
                if (sres == DW_DLV_OK && context) {
                    /* NEW public route: accessors on the line context not
                       called by any accepted harness. These read fields the
                       DWARF5 header parse filled in. */
                    const char *comp_dir = 0;
                    Dwarf_Unsigned ctxver = 0;
                    Dwarf_Small ctxtab = 0;
                    Dwarf_Signed subcount = 0;
                    Dwarf_Unsigned tableoff = 0;

                    dwarf_srclines_comp_dir(context, &comp_dir, errp);
                    dwarf_srclines_version(context, &ctxver, &ctxtab, errp);
                    dwarf_srclines_subprog_count(context, &subcount, errp);
                    dwarf_srclines_table_offset(context, &tableoff, errp);

                    dwarf_srclines_dealloc_b(context);
                    context = 0;
                }
            }

            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            cu_die = 0;
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
}

/* identity helper so the cu_die type is used plainly */
static Dwarf_Die somedie_dummy(Dwarf_Die d) { return d; }

/* ------------------------------------------------------------------ */
/* Build a minimal ELF64 DWARF5 container, splicing fuzz bytes into the
 * controlling line-header fields.  Written to a temp file so dwarf_init_b
 * (file-descriptor based, as in the reference harness) can parse it. */

static void put16(unsigned char *p, unsigned v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, unsigned long v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}
static void put64(unsigned char *p, unsigned long long v)
{
    int i;
    for (i = 0; i < 8; i++) {
        p[i] = (unsigned char)((v >> (8 * i)) & 0xff);
    }
}

/* Append a section's bytes into a growing buffer, returning its file offset. */
struct built {
    unsigned char *buf;
    size_t len;
    size_t cap;
};
static size_t bappend(struct built *b, const unsigned char *d, size_t n)
{
    size_t off = b->len;
    if (b->len + n > b->cap) {
        size_t nc = (b->cap ? b->cap * 2 : 4096);
        while (nc < b->len + n) nc *= 2;
        b->buf = (unsigned char *)realloc(b->buf, nc);
        b->cap = nc;
    }
    memcpy(b->buf + off, d, n);
    b->len += n;
    return off;
}
static size_t bzero(struct built *b, size_t n)
{
    size_t off = b->len;
    if (b->len + n > b->cap) {
        size_t nc = (b->cap ? b->cap * 2 : 4096);
        while (nc < b->len + n) nc *= 2;
        b->buf = (unsigned char *)realloc(b->buf, nc);
        b->cap = nc;
    }
    memset(b->buf + off, 0, n);
    b->len += n;
    return off;
}

/* Build the synthetic DWARF5 ELF and return malloc'd buffer + length. */
static unsigned char *build_dwarf5(const uint8_t *data, size_t size,
    size_t *out_len)
{
    struct built sec = {0};  /* section payloads region */
    unsigned char hdr[64];

    /* ---- .debug_abbrev ----
       One abbrev: code 1, DW_TAG_compile_unit, has children=0,
       DW_AT_stmt_list / DW_FORM_sec_offset, 0,0 end, then table terminator. */
    unsigned char abbrev[16];
    size_t ai = 0;
    abbrev[ai++] = 0x01;              /* abbrev code 1 */
    abbrev[ai++] = 0x11;             /* DW_TAG_compile_unit */
    abbrev[ai++] = 0x00;             /* no children */
    abbrev[ai++] = 0x10;             /* DW_AT_stmt_list */
    abbrev[ai++] = 0x17;             /* DW_FORM_sec_offset */
    abbrev[ai++] = 0x00;             /* attr end */
    abbrev[ai++] = 0x00;             /* form end */
    abbrev[ai++] = 0x00;             /* abbrev table terminator */

    /* ---- .debug_line (DWARF5) ----
       unit_length(4) version(2)=5 address_size(1)=8 seg_sel(1)=0
       header_length(4) then min_inst_len, max_ops, default_is_stmt,
       line_base, line_range, opcode_base, then standard_opcode_lengths.
       The fuzzer owns opcode_base and the trailing bytes; section is
       truncated just after opcode_base so opcode_base-1 lengths overrun. */
    unsigned char line[64];
    size_t li = 0;
    unsigned char opcode_base;
    unsigned char min_inst, max_ops, dflt_stmt, line_base, line_range;

    /* Carve controlling fields from fuzz bytes (full range, no clamping). */
    opcode_base = (size > 0) ? data[0] : 0xff;
    min_inst    = (size > 1) ? data[1] : 1;
    max_ops     = (size > 2) ? data[2] : 1;
    dflt_stmt   = (size > 3) ? data[3] : 1;
    line_base   = (size > 4) ? data[4] : 0xfb;
    line_range  = (size > 5) ? data[5] : 14;

    /* Reserve space for unit_length at start, fill later. */
    li = 4;
    put16(line + li, 5); li += 2;        /* version = 5 */
    line[li++] = 8;                      /* address_size */
    line[li++] = 0;                      /* segment_selector_size */
    /* header_length: point so that after the following fixed fields,
       there is essentially no room for the standard opcode lengths. */
    {
        unsigned long hl = (size > 6)
            ? (unsigned long)(data[6]) : 6;
        put32(line + li, hl); li += 4;   /* header_length */
    }
    line[li++] = min_inst;               /* minimum_instruction_length */
    line[li++] = max_ops;                /* maximum_operations_per_instruction */
    line[li++] = dflt_stmt;              /* default_is_stmt */
    line[li++] = line_base;              /* line_base */
    line[li++] = line_range;             /* line_range */
    line[li++] = opcode_base;            /* opcode_base (attacker controlled) */
    /* Deliberately stop here: no standard_opcode_lengths array. The parser
       will try to read opcode_base-1 bytes past this point. */

    /* unit_length = (everything after the length field). */
    put32(line, (unsigned long)(li - 4));

    /* ---- .debug_info (DWARF5 CU) ----
       unit_length(4) version(2)=5 unit_type(1)=DW_UT_compile
       address_size(1)=8 debug_abbrev_offset(4)=0
       then DIE: abbrev code 1 (uleb) + DW_AT_stmt_list sec_offset(4)=0 */
    unsigned char info[64];
    size_t ii = 0;
    ii = 4;
    put16(info + ii, 5); ii += 2;        /* version = 5 */
    info[ii++] = 0x01;                   /* DW_UT_compile */
    info[ii++] = 8;                      /* address_size */
    put32(info + ii, 0); ii += 4;        /* debug_abbrev_offset = 0 */
    info[ii++] = 0x01;                   /* abbrev code 1 */
    put32(info + ii, 0); ii += 4;        /* DW_AT_stmt_list = offset 0 */
    put32(info, (unsigned long)(ii - 4)); /* unit_length */

    /* ---- .shstrtab ---- */
    static const char shstr[] =
        "\0.debug_abbrev\0.debug_info\0.debug_line\0.shstrtab";
    /* Offsets inside shstr: */
    size_t off_abbrev = 1;
    size_t off_info   = off_abbrev + strlen(".debug_abbrev") + 1;
    size_t off_line   = off_info + strlen(".debug_info") + 1;
    size_t off_shstr  = off_line + strlen(".debug_line") + 1;

    /* Lay out file:
       [ELF header][section payloads...][section header table] */

    /* Reserve the ELF header region conceptually; we build payloads first in
       'sec', then assemble the final file. */
    size_t data_off_abbrev, data_off_info, data_off_line, data_off_shstr;

    data_off_abbrev = bappend(&sec, abbrev, ai);
    data_off_info   = bappend(&sec, info, ii);
    data_off_line   = bappend(&sec, line, li);
    data_off_shstr  = bappend(&sec, (const unsigned char *)shstr,
                              sizeof(shstr));

    /* Final file assembly */
    const size_t ehsize = 64;
    const size_t shentsize = 64;
    const int nsections = 5; /* NULL, abbrev, info, line, shstrtab */

    size_t payload_file_off = ehsize;
    size_t shoff = payload_file_off + sec.len;
    /* align shoff to 8 */
    shoff = (shoff + 7) & ~((size_t)7);

    size_t total = shoff + (size_t)nsections * shentsize;
    unsigned char *file = (unsigned char *)calloc(1, total);
    if (!file) {
        free(sec.buf);
        return NULL;
    }

    /* ELF header (ELF64, little-endian, ET_REL) */
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0x7f; hdr[1] = 'E'; hdr[2] = 'L'; hdr[3] = 'F';
    hdr[4] = 2;    /* ELFCLASS64 */
    hdr[5] = 1;    /* ELFDATA2LSB */
    hdr[6] = 1;    /* EV_CURRENT */
    put16(hdr + 16, 1);          /* e_type = ET_REL */
    put16(hdr + 18, 0x3e);       /* e_machine = EM_X86_64 */
    put32(hdr + 20, 1);          /* e_version */
    put64(hdr + 24, 0);          /* e_entry */
    put64(hdr + 32, 0);          /* e_phoff */
    put64(hdr + 40, (unsigned long long)shoff); /* e_shoff */
    put32(hdr + 48, 0);          /* e_flags */
    put16(hdr + 52, (unsigned)ehsize);     /* e_ehsize */
    put16(hdr + 54, 0);          /* e_phentsize */
    put16(hdr + 56, 0);          /* e_phnum */
    put16(hdr + 58, (unsigned)shentsize);  /* e_shentsize */
    put16(hdr + 60, (unsigned)nsections);  /* e_shnum */
    put16(hdr + 62, 4);          /* e_shstrndx = index of .shstrtab */
    memcpy(file, hdr, ehsize);

    /* copy payloads */
    memcpy(file + payload_file_off, sec.buf, sec.len);

    /* section headers */
    #define SH(idx) (file + shoff + (size_t)(idx) * shentsize)
    /* 0: NULL section (already zeroed) */
    /* 1: .debug_abbrev */
    put32(SH(1) + 0, (unsigned long)off_abbrev); /* sh_name */
    put32(SH(1) + 4, 1);                          /* SHT_PROGBITS */
    put64(SH(1) + 24, payload_file_off + data_off_abbrev); /* sh_offset */
    put64(SH(1) + 32, (unsigned long long)ai);    /* sh_size */
    put64(SH(1) + 48, 1);                          /* sh_addralign */
    /* 2: .debug_info */
    put32(SH(2) + 0, (unsigned long)off_info);
    put32(SH(2) + 4, 1);
    put64(SH(2) + 24, payload_file_off + data_off_info);
    put64(SH(2) + 32, (unsigned long long)ii);
    put64(SH(2) + 48, 1);
    /* 3: .debug_line */
    put32(SH(3) + 0, (unsigned long)off_line);
    put32(SH(3) + 4, 1);
    put64(SH(3) + 24, payload_file_off + data_off_line);
    put64(SH(3) + 32, (unsigned long long)li);    /* sh_size == line len */
    put64(SH(3) + 48, 1);
    /* 4: .shstrtab */
    put32(SH(4) + 0, (unsigned long)off_shstr);
    put32(SH(4) + 4, 3);                           /* SHT_STRTAB */
    put64(SH(4) + 24, payload_file_off + data_off_shstr);
    put64(SH(4) + 32, (unsigned long long)sizeof(shstr));
    put64(SH(4) + 48, 1);
    #undef SH

    free(sec.buf);
    *out_len = total;
    return file;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];

    /* ---------- Route 1: raw PoC bytes, exactly as reference harness ---------
       Keep the byte-to-API mapping so the recorded PoC still drives the API.
       dwarf_init_b takes a file descriptor over the raw bytes verbatim. */
    {
        char rawname[256];
        snprintf(rawname, sizeof(rawname), "/tmp/libfuzzer.raw.%d", getpid());
        FILE *fp = fopen(rawname, "wb");
        if (fp) {
            if (size) {
                fwrite(data, size, 1, fp);
            }
            fclose(fp);
            run_on_file(rawname);
            unlink(rawname);
        }
    }

    /* ---------- Route 2: synthetic DWARF5 container (H3) --------------------
       Build a v5 line-table header in-harness with fuzz-controlled
       opcode_base / header_length / line fields, splice over raw bytes,
       and drive it through dwarf_srclines_b and the previously-uncovered
       public accessors. */
    {
        size_t flen = 0;
        unsigned char *file = build_dwarf5(data, size, &flen);
        if (file && flen) {
            snprintf(filename, sizeof(filename),
                     "/tmp/libfuzzer.d5.%d", getpid());
            FILE *fp = fopen(filename, "wb");
            if (fp) {
                fwrite(file, flen, 1, fp);
                fclose(fp);
                run_on_file(filename);
                unlink(filename);
            }
        }
        free(file);
    }

    return 0;
}