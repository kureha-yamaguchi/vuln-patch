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

/* ---- small ELF64 + DWARF5 builder ---------------------------------------
   We hand-build a minimal ELF64 object with:
     .debug_abbrev   : one abbrev, DW_TAG_compile_unit with
                       DW_AT_stmt_list (DW_FORM_sec_offset)
     .debug_info     : DWARF5 CU header (version 5, unit_type DW_UT_compile,
                       address_size, abbrev_offset) + one DIE referencing
                       abbrev code 1 and a 4-byte stmt_list offset of 0.
     .debug_line     : DWARF5 line header (version=5), address_size,
                       segment_selector_size, header_length, min_inst_len,
                       max_ops_per_inst, default_is_stmt, line_base,
                       line_range, opcode_base, then FUZZ-OWNED trailing
                       bytes (standard_opcode_lengths, dir/file formats).
   The fuzzer owns opcode_base and the trailing region, and the section is
   deliberately short so opcode_base-1 can exceed what remains, driving
   _dwarf_read_line_table_header -> operandmismatch along the DWARF5 branch.
   -------------------------------------------------------------------------*/

static void put16(unsigned char *p, uint16_t v){ p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void put32(unsigned char *p, uint32_t v){
    p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff;
}
static void put64(unsigned char *p, uint64_t v){
    for (int i=0;i<8;i++){ p[i]=(unsigned char)(v & 0xff); v >>= 8; }
}

/* Build the DWARF5 .debug_line body from fuzz bytes. Returns malloc'd buffer. */
static unsigned char *build_debug_line(const uint8_t *fz, size_t fzlen,
    size_t *out_len)
{
    /* Fixed prologue fields for a DWARF5 line program header. */
    /* We will compute unit_length to cover exactly our emitted bytes so the
       length check passes; the overflow comes from opcode_base being larger
       than the remaining standard_opcode_lengths bytes. */

    unsigned char opcode_base = 13; /* default */
    if (fzlen >= 1) {
        opcode_base = fz[0]; /* fuzzer owns this - do NOT clamp */
    }

    /* trailing bytes (standard opcode lengths + dir/file formats) taken
       from the remaining fuzz input. Keep them deliberately short so that
       opcode_base-1 can exceed what is present. */
    const uint8_t *trail = (fzlen > 1) ? fz + 1 : NULL;
    size_t trail_len = (fzlen > 1) ? (fzlen - 1) : 0;
    /* Cap trailing so the section stays small and overrun is likely. */
    if (trail_len > 64) trail_len = 64;

    /* header layout after unit_length + version(2):
         address_size(1)
         segment_selector_size(1)
         header_length(4)   -> prologue_length
         minimum_instruction_length(1)
         maximum_operations_per_instruction(1)
         default_is_stmt(1)
         line_base(1)
         line_range(1)
         opcode_base(1)
         <standard_opcode_lengths...>  (fuzz trailing)
    */
    size_t after_ul; /* bytes after the 4-byte unit_length field */
    /* version .. opcode_base */
    size_t fixed = 2 /*version*/
                 + 1 /*address_size*/
                 + 1 /*seg_sel*/
                 + 4 /*header_length*/
                 + 1 /*min_inst_len*/
                 + 1 /*max_ops*/
                 + 1 /*default_is_stmt*/
                 + 1 /*line_base*/
                 + 1 /*line_range*/
                 + 1 /*opcode_base*/;
    after_ul = fixed + trail_len;

    size_t total = 4 /*unit_length*/ + after_ul;
    unsigned char *buf = (unsigned char *)malloc(total ? total : 1);
    if (!buf) { *out_len = 0; return NULL; }
    memset(buf, 0, total);

    size_t o = 0;
    put32(buf + o, (uint32_t)after_ul); o += 4;      /* unit_length (32-bit) */
    put16(buf + o, 5); o += 2;                        /* version = 5 */
    buf[o++] = 8;                                      /* address_size */
    buf[o++] = 0;                                      /* segment_selector_size */
    /* header_length: distance from just after this field to end-of-header.
       Make it moderately large so line_ptr advances but stays within unit. */
    {
        size_t hl_field_pos = o;
        (void)hl_field_pos;
        /* bytes after header_length field within our buffer: */
        size_t rest = (1/*min*/ +1/*max*/ +1/*is_stmt*/ +1/*lbase*/
                      +1/*lrange*/ +1/*obase*/ + trail_len);
        put32(buf + o, (uint32_t)rest); o += 4;
    }
    buf[o++] = 1;                                      /* minimum_instruction_length */
    buf[o++] = 1;                                      /* maximum_operations_per_instruction */
    buf[o++] = 1;                                      /* default_is_stmt */
    buf[o++] = (unsigned char)0xFB;                    /* line_base (-5) */
    buf[o++] = 14;                                     /* line_range */
    buf[o++] = opcode_base;                            /* opcode_base (fuzz-owned) */
    if (trail_len) {
        memcpy(buf + o, trail, trail_len);
        o += trail_len;
    }

    *out_len = total;
    return buf;
}

/* Build .debug_abbrev: code 1 => DW_TAG_compile_unit, children=0,
   attr DW_AT_stmt_list / DW_FORM_sec_offset, terminator, table terminator */
static unsigned char *build_abbrev(size_t *out_len)
{
    static const unsigned char tbl[] = {
        0x01,                 /* abbrev code 1 */
        0x11,                 /* DW_TAG_compile_unit */
        0x00,                 /* DW_CHILDREN_no */
        0x10, 0x17,           /* DW_AT_stmt_list, DW_FORM_sec_offset */
        0x00, 0x00,           /* end of attr list */
        0x00                  /* end of abbrev table */
    };
    unsigned char *b = (unsigned char *)malloc(sizeof(tbl));
    if (!b){ *out_len=0; return NULL; }
    memcpy(b, tbl, sizeof(tbl));
    *out_len = sizeof(tbl);
    return b;
}

/* Build DWARF5 .debug_info CU: header + one DIE. stmt_list offset = 0. */
static unsigned char *build_info(size_t *out_len)
{
    /* DWARF5 CU header:
         unit_length(4)
         version(2) = 5
         unit_type(1) = DW_UT_compile (0x01)
         address_size(1) = 8
         debug_abbrev_offset(4) = 0
       DIE:
         abbrev code (uleb) = 1
         DW_AT_stmt_list (sec_offset, 4 bytes) = 0
    */
    size_t after_ul = 2 + 1 + 1 + 4 /*header rest*/
                    + 1 /*abbrev code*/
                    + 4 /*stmt_list*/;
    size_t total = 4 + after_ul;
    unsigned char *b = (unsigned char *)malloc(total);
    if (!b){ *out_len=0; return NULL; }
    memset(b, 0, total);
    size_t o=0;
    put32(b+o,(uint32_t)after_ul); o+=4;   /* unit_length */
    put16(b+o,5); o+=2;                     /* version 5 */
    b[o++] = 0x01;                          /* DW_UT_compile */
    b[o++] = 8;                             /* address_size */
    put32(b+o,0); o+=4;                     /* debug_abbrev_offset = 0 */
    b[o++] = 0x01;                          /* abbrev code 1 */
    put32(b+o,0); o+=4;                     /* DW_AT_stmt_list = 0 */
    *out_len = total;
    return b;
}

/* Assemble a minimal ELF64 little-endian relocatable with the three
   debug sections + a .shstrtab. */
static unsigned char *build_elf(const uint8_t *fz, size_t fzlen, size_t *out_len)
{
    size_t abbrev_len=0, info_len=0, line_len=0;
    unsigned char *abbrev = build_abbrev(&abbrev_len);
    unsigned char *info   = build_info(&info_len);
    unsigned char *line   = build_debug_line(fz, fzlen, &line_len);
    if (!abbrev || !info || !line){
        free(abbrev); free(info); free(line);
        *out_len=0; return NULL;
    }

    /* Section name string table. */
    const char shstr[] =
        "\0.debug_abbrev\0.debug_info\0.debug_line\0.shstrtab\0";
    size_t shstr_len = sizeof(shstr); /* includes all embedded NULs */
    size_t off_abbrev_name = 1;
    size_t off_info_name   = off_abbrev_name + strlen(".debug_abbrev") + 1;
    size_t off_line_name   = off_info_name   + strlen(".debug_info") + 1;
    size_t off_shstr_name  = off_line_name   + strlen(".debug_line") + 1;

    const int NUM_SH = 5; /* NULL, abbrev, info, line, shstrtab */
    size_t ehsize = 64;
    size_t shentsize = 64;

    /* Layout: ehdr | abbrev | info | line | shstrtab | shdrs */
    size_t o = ehsize;
    size_t abbrev_off = o; o += abbrev_len;
    size_t info_off   = o; o += info_len;
    size_t line_off   = o; o += line_len;
    size_t shstr_off  = o; o += shstr_len;
    /* align shdr table to 8 */
    while (o % 8) o++;
    size_t shoff = o;
    size_t total = shoff + (size_t)NUM_SH * shentsize;

    unsigned char *e = (unsigned char *)calloc(1, total);
    if (!e){
        free(abbrev); free(info); free(line);
        *out_len=0; return NULL;
    }

    /* ELF header */
    e[0]=0x7f; e[1]='E'; e[2]='L'; e[3]='F';
    e[4]=2;   /* ELFCLASS64 */
    e[5]=1;   /* ELFDATA2LSB */
    e[6]=1;   /* EV_CURRENT */
    /* e_ident rest zero */
    put16(e+16, 1);        /* e_type = ET_REL */
    put16(e+18, 0x3e);     /* e_machine = x86-64 */
    put32(e+20, 1);        /* e_version */
    put64(e+24, 0);        /* e_entry */
    put64(e+32, 0);        /* e_phoff */
    put64(e+40, shoff);    /* e_shoff */
    put32(e+48, 0);        /* e_flags */
    put16(e+52, (uint16_t)ehsize);     /* e_ehsize */
    put16(e+54, 0);        /* e_phentsize */
    put16(e+56, 0);        /* e_phnum */
    put16(e+58, (uint16_t)shentsize);  /* e_shentsize */
    put16(e+60, (uint16_t)NUM_SH);     /* e_shnum */
    put16(e+62, (uint16_t)(NUM_SH-1)); /* e_shstrndx = last */

    /* copy section bodies */
    memcpy(e+abbrev_off, abbrev, abbrev_len);
    memcpy(e+info_off,   info,   info_len);
    memcpy(e+line_off,   line,   line_len);
    memcpy(e+shstr_off,  shstr,  shstr_len);

    /* section headers */
    unsigned char *sh = e + shoff;
    /* index 0: NULL section (all zero) */
    /* index 1: .debug_abbrev (SHT_PROGBITS=1) */
    {
        unsigned char *s = sh + 1*shentsize;
        put32(s+0,(uint32_t)off_abbrev_name); /* sh_name */
        put32(s+4,1);                          /* sh_type=PROGBITS */
        put64(s+8,0);                          /* sh_flags */
        put64(s+16,0);                         /* sh_addr */
        put64(s+24,abbrev_off);                /* sh_offset */
        put64(s+32,abbrev_len);                /* sh_size */
        put32(s+40,0);                         /* sh_link */
        put32(s+44,0);                         /* sh_info */
        put64(s+48,1);                         /* sh_addralign */
        put64(s+56,0);                         /* sh_entsize */
    }
    /* index 2: .debug_info */
    {
        unsigned char *s = sh + 2*shentsize;
        put32(s+0,(uint32_t)off_info_name);
        put32(s+4,1);
        put64(s+8,0);
        put64(s+16,0);
        put64(s+24,info_off);
        put64(s+32,info_len);
        put32(s+40,0);
        put32(s+44,0);
        put64(s+48,1);
        put64(s+56,0);
    }
    /* index 3: .debug_line */
    {
        unsigned char *s = sh + 3*shentsize;
        put32(s+0,(uint32_t)off_line_name);
        put32(s+4,1);
        put64(s+8,0);
        put64(s+16,0);
        put64(s+24,line_off);
        put64(s+32,line_len);
        put32(s+40,0);
        put32(s+44,0);
        put64(s+48,1);
        put64(s+56,0);
    }
    /* index 4: .shstrtab (SHT_STRTAB=3) */
    {
        unsigned char *s = sh + 4*shentsize;
        put32(s+0,(uint32_t)off_shstr_name);
        put32(s+4,3);
        put64(s+8,0);
        put64(s+16,0);
        put64(s+24,shstr_off);
        put64(s+32,shstr_len);
        put32(s+40,0);
        put32(s+44,0);
        put64(s+48,1);
        put64(s+56,0);
    }

    free(abbrev); free(info); free(line);
    *out_len = total;
    return e;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;

    /* Build a self-contained DWARF5 ELF, splicing fuzz bytes into the
       .debug_line opcode_base + trailing format region. */
    size_t elf_len = 0;
    unsigned char *elf = build_elf(data, size, &elf_len);
    if (!elf || elf_len == 0) { free(elf); return 0; }

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h3.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(elf); return 0; }
    fwrite(elf, 1, elf_len, fp);
    fclose(fp);
    free(elf);

    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;
    int res;

    int fd = open(filename, O_RDONLY);
    if (fd < 0) { unlink(filename); return 0; }

    res = dwarf_init_b(fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res != DW_DLV_OK) {
        if (dbg) dwarf_finish(dbg);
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
    static const Dwarf_Sig8 zerosig;
    type_signature = zerosig;

    res = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
        &version_stamp, &abbrev_offset, &address_size, &length_size,
        &extension_size, &type_signature, &typeoffset,
        &next_cu_header_offset, &header_cu_type, errp);
    if (res != DW_DLV_OK) {
        dwarf_finish(dbg);
        close(fd);
        unlink(filename);
        return 0;
    }

    Dwarf_Die cu_die = 0;
    res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
    if (res != DW_DLV_OK) {
        dwarf_finish(dbg);
        close(fd);
        unlink(filename);
        return 0;
    }

    /* ---- NEW ROUTE: build a line context via dwarf_srclines_b, then
       exercise dwarf_srclines_files_indexes (not exercised by the set),
       with an oracle on its reported counts. This drives the DWARF5
       _dwarf_read_line_table_header path and operandmismatch. ---- */
    {
        Dwarf_Unsigned lineversion = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context linecontext = 0;
        int sres = dwarf_srclines_b(cu_die, &lineversion, &table_count,
            &linecontext, errp);
        if (sres == DW_DLV_OK && linecontext) {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            int ires = dwarf_srclines_files_indexes(linecontext,
                &baseindex, &file_count, &endindex, errp);
            if (ires == DW_DLV_OK) {
                /* Oracle: endindex must equal baseindex+file_count for any
                   correct implementation of the index accounting. */
                if (endindex != baseindex + file_count) {
                    fprintf(stderr,
                        "[oracle:srclines_files_indexes] endindex(%lld) != "
                        "baseindex(%lld)+file_count(%lld)\n",
                        (long long)endindex,
                        (long long)baseindex,
                        (long long)file_count);
                    abort();
                }
                if (file_count < 0 || baseindex < 0 || endindex < 0) {
                    fprintf(stderr,
                        "[oracle:srclines_files_indexes] negative index/count "
                        "base=%lld count=%lld end=%lld\n",
                        (long long)baseindex,
                        (long long)file_count,
                        (long long)endindex);
                    abort();
                }
            }
            dwarf_srclines_dealloc_b(linecontext);
        }
    }

    /* Also drive the anchored dwarf_srcfiles path (reaches operandmismatch
       along the same DWARF5 header-parse branch). */
    {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        int fres = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
        if (fres == DW_DLV_OK) {
            for (Dwarf_Signed i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        }
    }

    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
    dwarf_finish(dbg);
    close(fd);
    unlink(filename);
    (void)error;
    return 0;
}