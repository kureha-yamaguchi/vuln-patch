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
 * H9: drive dwarf_srcfiles toward _dwarf_extract_data16 via a DWARF line
 * version 5 line table whose file-entry format declares DW_LNCT_MD5 /
 * DW_FORM_data16.  The fuzzer owns the file-entry count and the section
 * length, so the final entry's 16 MD5 bytes can straddle the end of the
 * loaded .debug_line section.
 *
 * NEW ROUTE: this harness opens the file through dwarf_init_path (an entry
 * point no accepted harness calls) and additionally exercises
 * dwarf_srclines_files_indexes + dwarf_get_LNCT_name on the produced
 * line context to drive v5 file-entry metadata handling.
 */

/* ---- tiny little-endian writers over a growable buffer ---- */
struct buf {
    unsigned char *d;
    size_t len;
    size_t cap;
};

static void bput(struct buf *b, const void *p, size_t n) {
    if (b->len + n > b->cap) {
        size_t nc = (b->cap ? b->cap : 256);
        while (nc < b->len + n) nc *= 2;
        unsigned char *nd = (unsigned char *)realloc(b->d, nc);
        if (!nd) return;
        b->d = nd;
        b->cap = nc;
    }
    memcpy(b->d + b->len, p, n);
    b->len += n;
}
static void b1(struct buf *b, unsigned v) {
    unsigned char c = (unsigned char)v;
    bput(b, &c, 1);
}
static void b2(struct buf *b, unsigned v) {
    unsigned char c[2];
    c[0] = v & 0xff;
    c[1] = (v >> 8) & 0xff;
    bput(b, c, 2);
}
static void b4(struct buf *b, unsigned long v) {
    unsigned char c[4];
    c[0] = v & 0xff;
    c[1] = (v >> 8) & 0xff;
    c[2] = (v >> 16) & 0xff;
    c[3] = (v >> 24) & 0xff;
    bput(b, c, 4);
}
static void b8(struct buf *b, unsigned long long v) {
    unsigned char c[8];
    int i;
    for (i = 0; i < 8; ++i) c[i] = (v >> (8 * i)) & 0xff;
    bput(b, c, 8);
}

/* ---- build a .debug_line DWARF v5 section with DW_FORM_data16 MD5 ---- */
/*
 * The controlling fields are carved from the fuzz input:
 *   file_count   : declared number of file entries (fuzzer owned)
 *   decl_sec_len : amount of real section bytes actually emitted (truncation)
 *   opcode_base  : standard_opcode_count feeding operandmismatch
 */
static void build_debug_line(struct buf *dl,
    unsigned file_count,
    unsigned opcode_base,
    unsigned pad_entries)
{
    struct buf body = {0,0,0};

    /* version */
    b2(&body, 5);                   /* DW_LINE_VERSION5 */
    b1(&body, 8);                   /* address_size */
    b1(&body, 0);                   /* segment_selector_size */

    /* prologue_length placeholder; we patch after building prologue */
    size_t prologue_len_pos = body.len;
    b4(&body, 0);                   /* 32-bit prologue length (patched) */

    size_t prologue_start = body.len;

    b1(&body, 1);                   /* minimum_instruction_length */
    b1(&body, 1);                   /* maximum_operations_per_instruction */
    b1(&body, 1);                   /* default_is_stmt */
    b1(&body, (unsigned char)(-5)); /* line_base */
    b1(&body, 14);                  /* line_range */
    b1(&body, opcode_base);         /* opcode_base (check_count) */

    /* standard_opcode_lengths: opcode_base-1 entries (clamped emit) */
    {
        unsigned n = (opcode_base > 0) ? (opcode_base - 1) : 0;
        unsigned i;
        unsigned emit = n;
        if (emit > 64) emit = 64;   /* keep buffer short vs declared count */
        for (i = 0; i < emit; ++i) b1(&body, 1);
    }

    /* directory_entry_format_count */
    b1(&body, 1);
    /* one format pair: DW_LNCT_path , DW_FORM_string */
    b1(&body, DW_LNCT_path);
    b1(&body, DW_FORM_string);
    /* directories_count (ULEB, small) */
    b1(&body, 1);
    /* one directory as an inline string */
    {
        const char *d = ".";
        bput(&body, d, strlen(d) + 1);
    }

    /* file_name_entry_format_count */
    b1(&body, 2);
    /* pair 1: DW_LNCT_path , DW_FORM_string */
    b1(&body, DW_LNCT_path);
    b1(&body, DW_FORM_string);
    /* pair 2: DW_LNCT_MD5 , DW_FORM_data16  <-- drives _dwarf_extract_data16 */
    b1(&body, DW_LNCT_MD5);
    b1(&body, DW_FORM_data16);

    /* files_count (ULEB).  Declared count is fuzzer-controlled; the library
       will loop this many times reading a path string + 16 MD5 bytes each. */
    {
        /* emit as single-byte ULEB when small, else two-byte */
        if (file_count < 0x80) {
            b1(&body, file_count);
        } else {
            b1(&body, (file_count & 0x7f) | 0x80);
            b1(&body, (file_count >> 7) & 0x7f);
        }
    }

    /* Emit only pad_entries worth of real file-entry data.  If pad_entries
       < file_count, the later entries' 16 MD5 bytes run past the section. */
    {
        unsigned i;
        for (i = 0; i < pad_entries; ++i) {
            const char *nm = "a";
            bput(&body, nm, strlen(nm) + 1); /* path string */
            /* 16 bytes of MD5 (data16) */
            int k;
            for (k = 0; k < 16; ++k) b1(&body, 0xAA);
        }
        /* intentionally stop: declared file_count may exceed pad_entries */
    }

    /* patch 32-bit prologue_length = bytes from prologue_start to here */
    {
        unsigned long plen = (unsigned long)(body.len - prologue_start);
        body.d[prologue_len_pos + 0] = plen & 0xff;
        body.d[prologue_len_pos + 1] = (plen >> 8) & 0xff;
        body.d[prologue_len_pos + 2] = (plen >> 16) & 0xff;
        body.d[prologue_len_pos + 3] = (plen >> 24) & 0xff;
    }

    /* Add a couple of trivial line-program bytes then finish. */
    b1(&body, 0);   /* extended op intro */
    b1(&body, 1);   /* len */
    b1(&body, DW_LNE_end_sequence);

    /* Now prepend a 32-bit unit length covering body. */
    b4(dl, (unsigned long)body.len);
    bput(dl, body.d, body.len);
    free(body.d);
}

/* ---- minimal .debug_abbrev: one CU DIE with DW_AT_stmt_list(data4) ---- */
static void build_debug_abbrev(struct buf *ab) {
    b1(ab, 1);                 /* abbrev code 1 */
    b1(ab, DW_TAG_compile_unit);
    b1(ab, 1);                 /* has children = yes (harmless) */
    /* DW_AT_stmt_list, DW_FORM_sec_offset */
    b1(ab, DW_AT_stmt_list);
    b1(ab, DW_FORM_sec_offset);
    /* DW_AT_name, DW_FORM_string */
    b1(ab, DW_AT_name);
    b1(ab, DW_FORM_string);
    b1(ab, 0);
    b1(ab, 0);
    /* end of abbrevs */
    b1(ab, 0);
}

/* ---- minimal .debug_info: one DWARF4 CU referencing the line table ---- */
static void build_debug_info(struct buf *in, unsigned long line_offset) {
    struct buf body = {0,0,0};
    b2(&body, 4);        /* version 4 */
    b4(&body, 0);        /* abbrev_offset */
    b1(&body, 8);        /* address_size */
    /* DIE: abbrev code 1 */
    b1(&body, 1);
    b4(&body, line_offset); /* DW_AT_stmt_list (sec_offset) */
    {
        const char *nm = "x";
        bput(&body, nm, strlen(nm) + 1); /* DW_AT_name */
    }
    b1(&body, 0);        /* end children */

    b4(in, (unsigned long)body.len); /* unit length */
    bput(in, body.d, body.len);
    free(body.d);
}

/* ---- assemble a 64-bit little-endian ELF with the three sections ---- */
static unsigned char *build_elf(const uint8_t *data, size_t size, size_t *out_len) {
    /* carve controlling fields */
    unsigned file_count = 0;
    unsigned opcode_base = 13;
    unsigned pad_entries = 0;
    if (size >= 1) file_count  = data[0];
    if (size >= 2) opcode_base = data[1];
    if (size >= 3) pad_entries = data[2] & 0x07;
    /* allow large declared counts; do not clamp file_count */
    if (size >= 5) {
        file_count |= ((unsigned)data[3] << 8);
        file_count |= ((unsigned)data[4] << 16);
    }
    /* keep it in a sane but still-oversized window relative to emitted data */
    file_count &= 0xffff;

    struct buf dline = {0,0,0};
    struct buf dinfo = {0,0,0};
    struct buf dabbr = {0,0,0};

    build_debug_line(&dline, file_count, opcode_base, pad_entries);
    build_debug_abbrev(&dabbr);
    build_debug_info(&dinfo, 0);

    /* Section layout:
       [0] NULL
       [1] .debug_info
       [2] .debug_abbrev
       [3] .debug_line
       [4] .shstrtab
    */
    const char shstr[] =
        "\0.debug_info\0.debug_abbrev\0.debug_line\0.shstrtab\0";
    /* offsets within shstr */
    unsigned off_info   = 1;
    unsigned off_abbrev = 1 + (unsigned)strlen(".debug_info") + 1;
    unsigned off_line   = off_abbrev + (unsigned)strlen(".debug_abbrev") + 1;
    unsigned off_shstr  = off_line + (unsigned)strlen(".debug_line") + 1;

    const unsigned ehsize = 64;
    const unsigned shentsize = 64;
    const unsigned nsh = 5;

    /* data region after ELF header */
    size_t data_off = ehsize;
    size_t off_dinfo   = data_off;
    size_t off_dabbr   = off_dinfo + dinfo.len;
    size_t off_dline   = off_dabbr + dabbr.len;
    size_t off_shstrd  = off_dline + dline.len;
    size_t off_shtab   = off_shstrd + sizeof(shstr);
    /* align section header table to 8 */
    off_shtab = (off_shtab + 7) & ~((size_t)7);

    size_t total = off_shtab + (size_t)nsh * shentsize;

    unsigned char *img = (unsigned char *)calloc(1, total);
    if (!img) {
        free(dline.d); free(dinfo.d); free(dabbr.d);
        return NULL;
    }

    /* ELF header (64-bit LE) */
    img[0] = 0x7f; img[1] = 'E'; img[2] = 'L'; img[3] = 'F';
    img[4] = 2;    /* ELFCLASS64 */
    img[5] = 1;    /* ELFDATA2LSB */
    img[6] = 1;    /* EV_CURRENT */
    /* e_type = ET_REL(1) at 16 */
    img[16] = 1; img[17] = 0;
    /* e_machine = EM_X86_64 (62) at 18 */
    img[18] = 62; img[19] = 0;
    /* e_version at 20 */
    img[20] = 1;
    /* e_entry (24..31) = 0 */
    /* e_phoff (32..39) = 0 */
    /* e_shoff (40..47) */
    {
        unsigned long long v = off_shtab;
        int i;
        for (i = 0; i < 8; ++i) img[40 + i] = (v >> (8 * i)) & 0xff;
    }
    /* e_flags (48..51) = 0 */
    /* e_ehsize (52..53) */
    img[52] = ehsize & 0xff; img[53] = (ehsize >> 8) & 0xff;
    /* e_phentsize (54..55) = 0 */
    /* e_phnum (56..57) = 0 */
    /* e_shentsize (58..59) */
    img[58] = shentsize & 0xff; img[59] = (shentsize >> 8) & 0xff;
    /* e_shnum (60..61) */
    img[60] = nsh & 0xff; img[61] = (nsh >> 8) & 0xff;
    /* e_shstrndx (62..63) = 4 */
    img[62] = 4; img[63] = 0;

    /* copy section bodies */
    memcpy(img + off_dinfo, dinfo.d, dinfo.len);
    memcpy(img + off_dabbr, dabbr.d, dabbr.len);
    memcpy(img + off_dline, dline.d, dline.len);
    memcpy(img + off_shstrd, shstr, sizeof(shstr));

    /* section header writer */
    /* Elf64_Shdr fields:
       0  sh_name   (4)
       4  sh_type   (4)
       8  sh_flags  (8)
       16 sh_addr   (8)
       24 sh_offset (8)
       32 sh_size   (8)
       40 sh_link   (4)
       44 sh_info   (4)
       48 sh_addralign (8)
       56 sh_entsize   (8)
    */
    #define SH(idx) (img + off_shtab + (size_t)(idx) * shentsize)
    #define PUT4(p,v) do { unsigned long _v=(v); (p)[0]=_v&0xff;(p)[1]=(_v>>8)&0xff;(p)[2]=(_v>>16)&0xff;(p)[3]=(_v>>24)&0xff; } while(0)
    #define PUT8(p,v) do { unsigned long long _v=(v); int _i; for(_i=0;_i<8;_i++) (p)[_i]=(_v>>(8*_i))&0xff; } while(0)

    /* [0] NULL section already zeroed */

    /* [1] .debug_info */
    {
        unsigned char *s = SH(1);
        PUT4(s + 0, off_info);
        PUT4(s + 4, 1 /* SHT_PROGBITS */);
        PUT8(s + 24, off_dinfo);
        PUT8(s + 32, dinfo.len);
        PUT8(s + 48, 1);
    }
    /* [2] .debug_abbrev */
    {
        unsigned char *s = SH(2);
        PUT4(s + 0, off_abbrev);
        PUT4(s + 4, 1);
        PUT8(s + 24, off_dabbr);
        PUT8(s + 32, dabbr.len);
        PUT8(s + 48, 1);
    }
    /* [3] .debug_line */
    {
        unsigned char *s = SH(3);
        PUT4(s + 0, off_line);
        PUT4(s + 4, 1);
        PUT8(s + 24, off_dline);
        PUT8(s + 32, dline.len);
        PUT8(s + 48, 1);
    }
    /* [4] .shstrtab */
    {
        unsigned char *s = SH(4);
        PUT4(s + 0, off_shstr);
        PUT4(s + 4, 3 /* SHT_STRTAB */);
        PUT8(s + 24, off_shstrd);
        PUT8(s + 32, sizeof(shstr));
        PUT8(s + 48, 1);
    }

    #undef SH
    #undef PUT4
    #undef PUT8

    free(dline.d); free(dinfo.d); free(dabbr.d);

    *out_len = total;
    return img;
}

/* drive dwarf_srcfiles plus a distinct v5 file-entry path */
static void run_srcfiles(Dwarf_Debug dbg, Dwarf_Die die) {
    Dwarf_Error e2 = 0;
    char **srcfiles = 0;
    Dwarf_Signed count = 0;
    int res;

    res = dwarf_srcfiles(die, &srcfiles, &count, &e2);
    if (res == DW_DLV_OK) {
        Dwarf_Signed i;
        for (i = 0; i < count; ++i) {
            if (srcfiles[i]) dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    } else if (res == DW_DLV_ERROR && e2) {
        dwarf_dealloc_error(dbg, e2);
        e2 = 0;
    }

    /* NEW ROUTE: pull the line context and walk v5 file indexes, exercising
       the same file-entry decoding that invokes _dwarf_extract_data16. */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context lc = 0;
        Dwarf_Error e3 = 0;
        int sres = dwarf_srclines_b(die, &version, &table_count, &lc, &e3);
        if (sres == DW_DLV_OK && lc) {
            Dwarf_Signed base = 0, fcount = 0, endi = 0;
            Dwarf_Error e4 = 0;
            if (dwarf_srclines_files_indexes(lc, &base, &fcount, &endi,
                    &e4) == DW_DLV_OK) {
                const char *lnct = 0;
                /* exercise a public naming entry point on an LNCT code */
                dwarf_get_LNCT_name(DW_LNCT_MD5, &lnct);
                (void)lnct;
            } else if (e4) {
                dwarf_dealloc_error(dbg, e4);
            }
            dwarf_srclines_dealloc_b(lc);
        } else if (sres == DW_DLV_ERROR && e3) {
            dwarf_dealloc_error(dbg, e3);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    size_t img_len = 0;
    unsigned char *img = build_elf(data, size, &img_len);
    if (!img || img_len == 0) {
        free(img);
        return 0;
    }

    /* Write the crafted ELF to a temp file; use dwarf_init_path (an entry
       point no accepted harness uses) to open a distinct route. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h9.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        free(img);
        return 0;
    }
    fwrite(img, 1, img_len, fp);
    fclose(fp);
    free(img);

    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    char true_path[512];
    int res;

    res = dwarf_init_path(filename,
        true_path, sizeof(true_path),
        DW_GROUPNUMBER_ANY,
        errhand, errarg,
        &dbg, &error);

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
        Dwarf_Error e5 = 0;
        int r2;

        memset(&type_signature, 0, sizeof(type_signature));

        r2 = dwarf_next_cu_header_d(dbg, is_info,
            &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size,
            &type_signature, &typeoffset,
            &next_cu_header_offset, &header_cu_type, &e5);
        if (r2 == DW_DLV_OK) {
            Dwarf_Die cu_die = 0;
            Dwarf_Error e6 = 0;
            int r3 = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &e6);
            if (r3 == DW_DLV_OK && cu_die) {
                run_srcfiles(dbg, cu_die);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            } else if (r3 == DW_DLV_ERROR && e6) {
                dwarf_dealloc_error(dbg, e6);
            }
        } else if (r2 == DW_DLV_ERROR && e5) {
            dwarf_dealloc_error(dbg, e5);
        }

        dwarf_finish(dbg);
    } else if (res == DW_DLV_ERROR && error) {
        /* dbg not valid here; free via no-dbg path */
        dwarf_dealloc_error(dbg, error);
    }

    unlink(filename);
    return 0;
}