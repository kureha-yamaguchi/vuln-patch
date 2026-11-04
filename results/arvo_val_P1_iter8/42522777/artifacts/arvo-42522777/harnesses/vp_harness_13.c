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
 * H7: drive a DWARF line version 5 table whose directory/file
 * entry-format tables use string forms (DW_FORM_line_strp / DW_FORM_string),
 * so that _dwarf_read_line_table_header calls _dwarf_decode_line_string_form
 * with header-declared offsets/counts carved from fuzz bytes.
 *
 * NEW ROUTE: in addition to the anchored dwarf_srcfiles call, this harness
 * drives the parsed line context through public query APIs that the accepted
 * set does not call:
 *   dwarf_srclines_version, dwarf_srclines_comp_dir, dwarf_srclines_data,
 *   dwarf_srclines_subprog_count.
 * These are exercised BEFORE the anchored crash reproduction, so on the fixed
 * build the whole fuzzing exploration continues from there.
 */

/* ---- tiny little-endian writers for building an ELF in memory ---- */
static void w16(uint8_t *p, uint16_t v){ p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void w32(uint8_t *p, uint32_t v){ p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff; }
static void w64(uint8_t *p, uint64_t v){ w32(p,(uint32_t)v); w32(p+4,(uint32_t)(v>>32)); }

/*
 * Build a minimal 64-bit ELF with:
 *   .debug_abbrev   - one abbrev: DW_TAG_compile_unit with DW_AT_stmt_list(sec_offset)
 *   .debug_info     - one CU referencing the line table at offset 0
 *   .debug_line     - a DWARF v5 line-table prologue whose directory/file
 *                     entry formats reference string forms; fuzz-controlled.
 *   .debug_line_str - a small string pool
 *   .debug_str      - a small string pool
 * The fuzz bytes drive the entry-format table, form codes, offsets and the
 * standard_opcode_count region.
 */
static unsigned char *build_elf(const uint8_t *data, size_t size, size_t *out_len)
{
    /* ---- Construct the .debug_line (v5) section body from fuzz bytes ---- */
    /* We carve controlling fields but leave the fuzzer the full range. */
    uint8_t carve[64];
    memset(carve, 0, sizeof(carve));
    size_t ncarve = size < sizeof(carve) ? size : sizeof(carve);
    if (ncarve) memcpy(carve, data, ncarve);

    /* Line program body: let the remaining fuzz bytes be opcode stream. */
    const uint8_t *body = data;
    size_t bodylen = size;

    /* Assemble .debug_line into a growable buffer. */
    size_t lcap = 4096 + bodylen;
    uint8_t *lt = (uint8_t*)calloc(1, lcap);
    if (!lt) return NULL;
    size_t p = 0;

    /* total_length placeholder (32-bit DWARF) - fill later */
    size_t total_len_pos = p; p += 4;
    size_t after_len = p;

    w16(lt + p, 5); p += 2;                     /* version = 5 */
    lt[p++] = carve[0] ? carve[0] : 8;          /* address_size (fuzzed) */
    lt[p++] = carve[1];                          /* segment_selector_size (fuzzed) */

    /* prologue_length placeholder */
    size_t prologue_len_pos = p; p += 4;
    size_t prologue_start = p;

    lt[p++] = carve[2] ? carve[2] : 1;          /* minimum_instruction_length */
    lt[p++] = carve[3] ? carve[3] : 1;          /* max_ops_per_instruction */
    lt[p++] = 1;                                 /* default_is_stmt */
    lt[p++] = (uint8_t)0xfb;                     /* line_base (-5) */
    lt[p++] = 14;                                /* line_range */
    uint8_t opcode_base = carve[4] ? carve[4] : 13; /* fuzzed opcode_base */
    lt[p++] = opcode_base;
    /* standard_opcode_lengths: opcode_base-1 entries (clamp to buffer) */
    unsigned stdcount = opcode_base ? (unsigned)(opcode_base - 1) : 0;
    for (unsigned i = 0; i < stdcount && p < lcap - 256; ++i) {
        lt[p++] = (i < sizeof(carve) - 8) ? carve[8 + i] : 0;
    }

    /* ---- directory_entry_format_count + formats (v5) ---- */
    /* Use a string form so _dwarf_decode_line_string_form is reached. */
    lt[p++] = 1;                                 /* directory_entry_format_count */
    /* one pair: content type = DW_LNCT_path, form = (fuzzed string form) */
    lt[p++] = DW_LNCT_path;
    /* carve[5] chooses the form; bias toward string forms */
    {
        uint8_t f = carve[5] & 0x3;
        uint8_t form;
        switch (f) {
            case 0: form = DW_FORM_line_strp; break;
            case 1: form = DW_FORM_strp; break;
            case 2: form = DW_FORM_string; break;
            default: form = DW_FORM_strp; break;
        }
        lt[p++] = form;
    }
    /* directories_count (ULEB, single byte here) - fuzzed */
    lt[p++] = carve[6];                          /* number of directory entries */
    {
        /* For each directory: a line_strp/strp offset (4 bytes) OR inline string */
        uint8_t f = carve[5] & 0x3;
        unsigned dcount = carve[6];
        if (dcount > 8) dcount = 8;              /* keep container small */
        for (unsigned i = 0; i < dcount && p < lcap - 128; ++i) {
            if (f == 2) {
                /* inline string */
                lt[p++] = 'd'; lt[p++] = 0;
            } else {
                /* strp/line_strp offset - fuzzed, may exceed str section */
                uint32_t off = 0;
                size_t base = 16 + (size_t)i * 4;
                if (base + 3 < sizeof(carve))
                    off = (uint32_t)carve[base] |
                          ((uint32_t)carve[base+1] << 8) |
                          ((uint32_t)carve[base+2] << 16) |
                          ((uint32_t)carve[base+3] << 24);
                w32(lt + p, off); p += 4;
            }
        }
    }

    /* ---- file_name_entry_format_count + formats (v5) ---- */
    lt[p++] = 1;                                 /* file_name_entry_format_count */
    lt[p++] = DW_LNCT_path;
    {
        uint8_t f = carve[7] & 0x3;
        uint8_t form;
        switch (f) {
            case 0: form = DW_FORM_line_strp; break;
            case 1: form = DW_FORM_strp; break;
            case 2: form = DW_FORM_string; break;
            default: form = DW_FORM_line_strp; break;
        }
        lt[p++] = form;
    }
    /* file_names_count (ULEB single byte) - fuzzed */
    lt[p++] = carve[8] ? carve[8] : 1;
    {
        uint8_t f = carve[7] & 0x3;
        unsigned fcount = carve[8] ? carve[8] : 1;
        if (fcount > 8) fcount = 8;
        for (unsigned i = 0; i < fcount && p < lcap - 64; ++i) {
            if (f == 2) {
                lt[p++] = 'f'; lt[p++] = 0;
            } else {
                uint32_t off = 0;
                size_t base = 40 + (size_t)i * 2;
                if (base + 1 < sizeof(carve))
                    off = (uint32_t)carve[base] |
                          ((uint32_t)carve[base+1] << 8);
                w32(lt + p, off); p += 4;
            }
        }
    }

    /* fill prologue_length = bytes from prologue_start..here */
    w32(lt + prologue_len_pos, (uint32_t)(p - prologue_start));

    /* line number program: splice some fuzz body bytes */
    {
        size_t take = bodylen;
        if (take > 256) take = 256;
        if (p + take < lcap) {
            memcpy(lt + p, body, take);
            p += take;
        }
    }

    /* fill total_length = bytes after the length field */
    w32(lt + total_len_pos, (uint32_t)(p - after_len));

    size_t line_size = p;

    /* ---- .debug_line_str pool (small, so strp offsets can overrun) ---- */
    static const uint8_t line_str[] = { 0, 'A', 0, 'B', 0 };
    size_t line_str_size = sizeof(line_str);

    /* ---- .debug_str pool ---- */
    static const uint8_t dstr[] = { 0, 'x', 0, 'y', 0 };
    size_t dstr_size = sizeof(dstr);

    /* ---- .debug_abbrev ---- */
    /* abbrev 1: DW_TAG_compile_unit, no children,
       DW_AT_stmt_list / DW_FORM_sec_offset, end-of-attrs, end-of-abbrev */
    uint8_t abbrev[16];
    size_t ab = 0;
    abbrev[ab++] = 1;                    /* abbrev code */
    abbrev[ab++] = DW_TAG_compile_unit;  /* tag */
    abbrev[ab++] = 0;                    /* DW_CHILDREN_no */
    abbrev[ab++] = DW_AT_stmt_list;      /* attr */
    abbrev[ab++] = DW_FORM_sec_offset;   /* form */
    abbrev[ab++] = 0; abbrev[ab++] = 0;  /* end of attr list */
    abbrev[ab++] = 0;                    /* end of abbrev table */
    size_t abbrev_size = ab;

    /* ---- .debug_info (DWARF v4 CU header, 32-bit) ---- */
    /* CU: length(4) version(2) abbrev_off(4) addr_size(1) + DIE */
    uint8_t info[32];
    size_t ii = 0;
    size_t info_len_pos = ii; ii += 4;   /* unit_length placeholder */
    size_t info_after = ii;
    w16(info + ii, 4); ii += 2;          /* version 4 */
    w32(info + ii, 0); ii += 4;          /* debug_abbrev_offset = 0 */
    info[ii++] = 8;                      /* address_size */
    info[ii++] = 1;                      /* DIE: abbrev code 1 */
    w32(info + ii, 0); ii += 4;          /* DW_AT_stmt_list = offset 0 */
    w32(info + info_len_pos, (uint32_t)(ii - info_after));
    size_t info_size = ii;

    /* ---- Assemble the ELF (64-bit, little-endian) ---- */
    /* Sections: NULL, .debug_abbrev, .debug_info, .debug_line,
       .debug_line_str, .debug_str, .shstrtab */
    const char shstr[] =
        "\0.debug_abbrev\0.debug_info\0.debug_line\0"
        ".debug_line_str\0.debug_str\0.shstrtab";
    size_t shstr_size = sizeof(shstr);

    size_t off_abbrev = 0x200;
    size_t off_info     = off_abbrev + abbrev_size;
    size_t off_line     = off_info + info_size;
    size_t off_linestr  = off_line + line_size;
    size_t off_dstr     = off_linestr + line_str_size;
    size_t off_shstr    = off_dstr + dstr_size;
    size_t off_sh       = (off_shstr + shstr_size + 15) & ~((size_t)15);

    size_t nsh = 7;
    size_t total = off_sh + nsh * 64;

    unsigned char *elf = (unsigned char*)calloc(1, total);
    if (!elf) { free(lt); return NULL; }

    /* ELF header (64 bytes) */
    elf[0]=0x7f; elf[1]='E'; elf[2]='L'; elf[3]='F';
    elf[4]=2;  /* 64-bit */
    elf[5]=1;  /* little-endian */
    elf[6]=1;  /* version */
    w16(elf+16, 2);       /* e_type = ET_EXEC */
    w16(elf+18, 0x3e);    /* e_machine = x86-64 */
    w32(elf+20, 1);       /* e_version */
    w64(elf+24, 0);       /* e_entry */
    w64(elf+32, 0);       /* e_phoff */
    w64(elf+40, off_sh);  /* e_shoff */
    w32(elf+48, 0);       /* e_flags */
    w16(elf+52, 64);      /* e_ehsize */
    w16(elf+54, 0);       /* e_phentsize */
    w16(elf+56, 0);       /* e_phnum */
    w16(elf+58, 64);      /* e_shentsize */
    w16(elf+60, (uint16_t)nsh); /* e_shnum */
    w16(elf+62, 6);       /* e_shstrndx */

    /* copy section bodies */
    memcpy(elf + off_abbrev,  abbrev,   abbrev_size);
    memcpy(elf + off_info,    info,     info_size);
    memcpy(elf + off_line,    lt,       line_size);
    memcpy(elf + off_linestr, line_str, line_str_size);
    memcpy(elf + off_dstr,    dstr,     dstr_size);
    memcpy(elf + off_shstr,   shstr,    shstr_size);

    free(lt);

    /* section header writer */
    /* name offsets into shstr */
    uint32_t n_abbrev   = 1;
    uint32_t n_info     = n_abbrev + 14;        /* ".debug_abbrev\0" = 14 */
    uint32_t n_line     = n_info + 12;          /* ".debug_info\0" = 12 */
    uint32_t n_linestr  = n_line + 12;          /* ".debug_line\0" = 12 */
    uint32_t n_dstr     = n_linestr + 16;       /* ".debug_line_str\0" = 16 */
    uint32_t n_shstr    = n_dstr + 11;          /* ".debug_str\0" = 11 */

    struct { uint32_t name; uint64_t off; uint64_t sz; } secs[7];
    /* section 0: NULL */
    memset(&secs[0], 0, sizeof(secs[0]));
    secs[1].name = n_abbrev;  secs[1].off = off_abbrev;  secs[1].sz = abbrev_size;
    secs[2].name = n_info;    secs[2].off = off_info;    secs[2].sz = info_size;
    secs[3].name = n_line;    secs[3].off = off_line;    secs[3].sz = line_size;
    secs[4].name = n_linestr; secs[4].off = off_linestr; secs[4].sz = line_str_size;
    secs[5].name = n_dstr;    secs[5].off = off_dstr;    secs[5].sz = dstr_size;
    secs[6].name = n_shstr;   secs[6].off = off_shstr;   secs[6].sz = shstr_size;

    for (size_t s = 0; s < nsh; ++s) {
        uint8_t *sh = elf + off_sh + s * 64;
        w32(sh + 0, secs[s].name);              /* sh_name */
        w32(sh + 4, (s == 0) ? 0 : 1);          /* sh_type: PROGBITS(1) */
        w64(sh + 8, 0);                          /* sh_flags */
        w64(sh + 16, 0);                         /* sh_addr */
        w64(sh + 24, secs[s].off);               /* sh_offset */
        w64(sh + 32, secs[s].sz);                /* sh_size */
        w32(sh + 40, 0);                         /* sh_link */
        w32(sh + 44, 0);                         /* sh_info */
        w64(sh + 48, 1);                         /* sh_addralign */
        w64(sh + 56, 0);                         /* sh_entsize */
    }
    if (nsh > 0) w32(elf + off_sh + 0 + 4, 0);  /* section 0 type = NULL */

    *out_len = total;
    return elf;
}

/* Drive the parsed line context through public query APIs that the
   accepted harness set does NOT call, to open a new route into the
   v5 line-header / string-form decode region. */
static void explore_linecontext(Dwarf_Die die)
{
    Dwarf_Error e = 0;
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context ctx = 0;
    int sres;

    sres = dwarf_srclines_b(die, &version, &table_count, &ctx, &e);
    if (sres != DW_DLV_OK) {
        if (e) dwarf_dealloc_error(0, e);
        return;
    }

    /* New-route public query functions (not in accepted set): */
    {
        Dwarf_Unsigned v = 0;
        Dwarf_Error le = 0;
        if (dwarf_srclines_version(ctx, &v, &le) == DW_DLV_ERROR && le)
            dwarf_dealloc_error(0, le);
    }
    {
        const char *name = 0;
        Dwarf_Unsigned dirindex = 0;
        const char *compdir = 0;
        Dwarf_Error le = 0;
        if (dwarf_srclines_comp_dir(ctx, &compdir, &le) == DW_DLV_ERROR && le)
            dwarf_dealloc_error(0, le);
        (void)name; (void)dirindex;
    }
    {
        Dwarf_Signed scount = 0;
        Dwarf_Error le = 0;
        if (dwarf_srclines_subprog_count(ctx, &scount, &le) == DW_DLV_ERROR && le)
            dwarf_dealloc_error(0, le);
    }
    {
        Dwarf_Signed baseindex = 0, filecount = 0, endindex = 0;
        Dwarf_Error le = 0;
        if (dwarf_srclines_files_indexes(ctx, &baseindex, &filecount,
                &endindex, &le) == DW_DLV_ERROR && le)
            dwarf_dealloc_error(0, le);
    }

    dwarf_srclines_dealloc_b(ctx);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 16) return 0;

    size_t elf_len = 0;
    unsigned char *elf = build_elf(data, size, &elf_len);
    if (!elf) return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h7.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(elf); return 0; }
    fwrite(elf, 1, elf_len, fp);
    fclose(fp);
    free(elf);

    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    int fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) { unlink(filename); return 0; }

    int res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
                           &dbg, &error);
    if (res != DW_DLV_OK) {
        if (error) dwarf_dealloc_error(dbg, error);
        dwarf_finish(dbg);
        close(fuzz_fd);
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
    static const Dwarf_Sig8 zerosig;
    type_signature = zerosig;

    /* Walk all CUs so the v5 line-table path is driven repeatedly. */
    int cu_guard = 0;
    while (cu_guard++ < 8) {
        res = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
                &version_stamp, &abbrev_offset, &address_size,
                &length_size, &extension_size, &type_signature,
                &typeoffset, &next_cu_header_offset, &header_cu_type,
                &error);
        if (res == DW_DLV_NO_ENTRY) break;
        if (res != DW_DLV_OK) {
            if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
            break;
        }

        Dwarf_Die cu_die = 0;
        res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
        if (res != DW_DLV_OK) {
            if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
            continue;
        }

        /* NEW ROUTE: query line context via APIs the accepted set
           never calls — driven BEFORE the anchored crash reproduction. */
        explore_linecontext(cu_die);

        /* ANCHOR: reproduce the known operandmismatch path, which on the
           v5 table also exercises _dwarf_decode_line_string_form. */
        {
            Dwarf_Signed count = 0;
            char **srcfiles = 0;
            Dwarf_Error e2 = 0;
            int sres = dwarf_srcfiles(cu_die, &srcfiles, &count, &e2);
            if (sres == DW_DLV_OK) {
                for (Dwarf_Signed i = 0; i < count; ++i)
                    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
            } else if (e2) {
                dwarf_dealloc_error(dbg, e2);
            }
        }

        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
    }

    if (error) dwarf_dealloc_error(dbg, error);
    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}