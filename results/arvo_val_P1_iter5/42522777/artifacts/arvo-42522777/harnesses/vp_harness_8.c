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

/* ---- tiny ELF64 + DWARF v5 .debug_line scaffold builder ---- */

static void put16(unsigned char *p, uint16_t v){ p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void put32(unsigned char *p, uint32_t v){
    p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff;
}
static void put64(unsigned char *p, uint64_t v){
    put32(p,(uint32_t)v); put32(p+4,(uint32_t)(v>>32));
}

/* Build an ELF64 object with .debug_abbrev, .debug_info, .debug_line.
   The .debug_line unit is DWARF version 5; controlling header fields are
   carved from the fuzz bytes so libFuzzer can violate the length/opcode
   assumptions that reach operandmismatch. Returns malloc'd buffer. */
static unsigned char *build_elf(const uint8_t *data, size_t size, size_t *out_len)
{
    /* ---------- carve controlling fields from fuzz input ---------- */
    uint8_t addr_size = 8;
    uint8_t seg_sel_size = 0;
    uint8_t min_inst_len = 1;
    uint8_t max_ops = 1;
    uint8_t default_is_stmt = 1;
    int8_t  line_base = -5;
    uint8_t line_range = 14;
    uint8_t opcode_base = 13;          /* standard_opcode_lengths count = opcode_base-1 */
    uint32_t total_length_override = 0; /* if nonzero, overrides computed total_length */
    uint32_t prologue_len_override = 0;
    const uint8_t *payload = data;
    size_t payload_len = size;

    if (size >= 16) {
        addr_size            = data[0] ? data[0] : 8;
        seg_sel_size         = data[1];
        min_inst_len         = data[2] ? data[2] : 1;
        max_ops              = data[3] ? data[3] : 1;
        default_is_stmt      = data[4] & 1;
        line_base            = (int8_t)data[5];
        line_range           = data[6] ? data[6] : 1;
        opcode_base          = data[7];   /* fully fuzzed: this drives check_count */
        total_length_override= (uint32_t)data[8]  | ((uint32_t)data[9] <<8)
                             | ((uint32_t)data[10]<<16) | ((uint32_t)data[11]<<24);
        prologue_len_override= (uint32_t)data[12] | ((uint32_t)data[13]<<8)
                             | ((uint32_t)data[14]<<16)| ((uint32_t)data[15]<<24);
        payload = data + 16;
        payload_len = size - 16;
    }

    /* standard_opcode_lengths array length = opcode_base - 1 (if opcode_base>=1) */
    unsigned std_count = (opcode_base >= 1) ? (unsigned)(opcode_base - 1) : 0u;

    /* ---------- build the .debug_line prologue (v5) ---------- */
    /* Layout after the initial length + version:
         addr_size(1) seg_sel_size(1) header_length(4)
         min_inst_len(1) max_ops(1) default_is_stmt(1)
         line_base(1) line_range(1) opcode_base(1)
         standard_opcode_lengths[std_count]
         directory_entry_format_count(1)=1
           format pair: DW_LNCT_path(1=uleb) DW_FORM_string(0x08)
         directories_count(uleb)=1
           "d\0"
         file_name_entry_format_count(1)=1
           format pair: DW_LNCT_path(1) DW_FORM_string(0x08)
         file_names_count(uleb)=1
           "f\0" + dir index uleb? (only path format => just "f\0")
         then program bytes (copy some payload)
    */

    /* Pull up to a bounded chunk of payload into the standard_opcode_lengths
       and the line program so the fuzzer owns operand counts / linetable. */
    unsigned char optbl[256];
    for (unsigned i = 0; i < std_count && i < sizeof(optbl); ++i) {
        optbl[i] = (payload_len > i) ? payload[i] : 1;
    }
    unsigned std_emit = std_count > sizeof(optbl) ? sizeof(optbl) : std_count;

    /* program region: splice remaining payload (bounded) */
    size_t prog_len = payload_len;
    if (prog_len > 4096) prog_len = 4096;

    /* assemble prologue body (after version field) into a temp buffer */
    unsigned char body[8192];
    size_t b = 0;
    body[b++] = addr_size;
    body[b++] = seg_sel_size;
    size_t header_length_pos = b;      /* 4 bytes header_length placeholder */
    put32(body + b, 0); b += 4;
    size_t prologue_start = b;         /* header_length counts from here */
    body[b++] = min_inst_len;
    body[b++] = max_ops;
    body[b++] = default_is_stmt;
    body[b++] = (unsigned char)line_base;
    body[b++] = line_range;
    body[b++] = opcode_base;
    for (unsigned i = 0; i < std_emit; ++i) body[b++] = optbl[i];

    /* directory_entry_format_count + one format pair */
    body[b++] = 1;            /* format count */
    body[b++] = 1;            /* DW_LNCT_path */
    body[b++] = 0x08;         /* DW_FORM_string */
    body[b++] = 1;            /* directories_count (uleb, small) */
    body[b++] = 'd'; body[b++] = 0;

    /* file_name_entry_format_count + one pair */
    body[b++] = 1;            /* format count */
    body[b++] = 1;            /* DW_LNCT_path */
    body[b++] = 0x08;         /* DW_FORM_string */
    body[b++] = 1;            /* file_names_count (uleb) */
    body[b++] = 'f'; body[b++] = 0;

    size_t prologue_end = b;  /* end of prologue */

    /* splice payload as line program bytes */
    for (size_t i = 0; i < prog_len && b < sizeof(body); ++i)
        body[b++] = payload[i];

    size_t body_len = b;

    /* header_length (prologue_length) = bytes from prologue_start to prologue_end,
       unless the fuzzer overrides it. */
    uint32_t header_length = prologue_len_override ? prologue_len_override
                             : (uint32_t)(prologue_end - prologue_start);
    put32(body + header_length_pos, header_length);

    /* ---------- assemble full .debug_line section (32-bit initial length) ---------- */
    /* [length(4)] [version(2)=5] [body...]  ; length covers version+body */
    size_t dl_content = 2 /*version*/ + body_len;
    uint32_t total_length = total_length_override ? total_length_override
                            : (uint32_t)dl_content;

    size_t debug_line_size = 4 + dl_content;
    unsigned char *debug_line = (unsigned char *)malloc(debug_line_size + 16);
    if (!debug_line) return NULL;
    put32(debug_line, total_length);
    put16(debug_line + 4, 5);              /* DWARF line version 5 */
    memcpy(debug_line + 6, body, body_len);

    /* ---------- .debug_abbrev ----------
       One abbrev: code=1, DW_TAG_compile_unit(0x11), children=no,
       DW_AT_stmt_list(0x10) DW_FORM_sec_offset(0x17), 0,0 terminator, 0 end */
    unsigned char dabbrev[] = {
        0x01,             /* abbrev code */
        0x11,             /* DW_TAG_compile_unit */
        0x00,             /* DW_CHILDREN_no */
        0x10, 0x17,       /* DW_AT_stmt_list, DW_FORM_sec_offset */
        0x00, 0x00,       /* end of attrs */
        0x00              /* end of abbrevs */
    };
    size_t dabbrev_size = sizeof(dabbrev);

    /* ---------- .debug_info ----------
       CU header (32-bit DWARF v4 style so cc_address_size is set):
       unit_length(4) version(2) abbrev_offset(4) address_size(1)
       then DIE: abbrev code=1, stmt_list sec_offset(4)=0 */
    unsigned char dinfo[64];
    size_t di = 0;
    size_t ul_pos = di; put32(dinfo + di, 0); di += 4; /* unit_length placeholder */
    put16(dinfo + di, 4); di += 2;      /* version 4 */
    put32(dinfo + di, 0); di += 4;      /* abbrev_offset */
    dinfo[di++] = addr_size;            /* address_size (carved) */
    /* DIE */
    dinfo[di++] = 0x01;                 /* abbrev code */
    put32(dinfo + di, 0); di += 4;      /* DW_AT_stmt_list = sec_offset 0 */
    uint32_t unit_length = (uint32_t)(di - 4);
    put32(dinfo + ul_pos, unit_length);
    size_t dinfo_size = di;

    /* ---------- lay out ELF64 ---------- */
    /* sections: 0=NULL 1=.debug_abbrev 2=.debug_info 3=.debug_line 4=.shstrtab */
    const char shstr[] = "\0.debug_abbrev\0.debug_info\0.debug_line\0.shstrtab\0";
    size_t shstr_size = sizeof(shstr);
    /* name offsets within shstr */
    uint32_t off_abbrev = 1;
    uint32_t off_info   = 1 + 14;   /* after ".debug_abbrev\0" (13+1) */
    uint32_t off_line   = off_info + 12; /* after ".debug_info\0" (11+1) */
    uint32_t off_shstr  = off_line + 12; /* after ".debug_line\0" (11+1) */

    size_t ehsize = 64;
    size_t shentsize = 64;
    size_t nsect = 5;

    size_t off = ehsize;
    size_t abbrev_off = off; off += dabbrev_size;
    size_t info_off   = off; off += dinfo_size;
    size_t line_off   = off; off += debug_line_size;
    size_t shstr_off  = off; off += shstr_size;
    /* align section header table to 8 */
    while (off % 8) off++;
    size_t shoff = off;
    size_t total = shoff + nsect * shentsize;

    unsigned char *elf = (unsigned char *)calloc(1, total);
    if (!elf) { free(debug_line); return NULL; }

    /* ELF header */
    elf[0]=0x7f; elf[1]='E'; elf[2]='L'; elf[3]='F';
    elf[4]=2;  /* ELFCLASS64 */
    elf[5]=1;  /* ELFDATA2LSB */
    elf[6]=1;  /* EV_CURRENT */
    put16(elf+16, 1);        /* ET_REL */
    put16(elf+18, 0x3e);     /* EM_X86_64 */
    put32(elf+20, 1);        /* version */
    put64(elf+24, 0);        /* entry */
    put64(elf+32, 0);        /* phoff */
    put64(elf+40, shoff);    /* shoff */
    put32(elf+48, 0);        /* flags */
    put16(elf+52, (uint16_t)ehsize);     /* ehsize */
    put16(elf+54, 0);        /* phentsize */
    put16(elf+56, 0);        /* phnum */
    put16(elf+58, (uint16_t)shentsize);  /* shentsize */
    put16(elf+60, (uint16_t)nsect);      /* shnum */
    put16(elf+62, 4);        /* shstrndx */

    /* section contents */
    memcpy(elf + abbrev_off, dabbrev, dabbrev_size);
    memcpy(elf + info_off, dinfo, dinfo_size);
    memcpy(elf + line_off, debug_line, debug_line_size);
    memcpy(elf + shstr_off, shstr, shstr_size);
    free(debug_line);

    /* section headers */
    unsigned char *sh = elf + shoff;
    /* [0] NULL already zero */
    /* helper to fill an SHT_PROGBITS section */
    #define FILL_SH(idx, name, offv, sz) do { \
        unsigned char *s = sh + (idx)*shentsize; \
        put32(s+0, (name)); \
        put32(s+4, 1 /*SHT_PROGBITS*/); \
        put64(s+8, 0); \
        put64(s+16,0); \
        put64(s+24,(offv)); \
        put64(s+32,(sz)); \
        put32(s+40,0); \
        put32(s+44,0); \
        put64(s+48,1); \
        put64(s+56,0); \
    } while(0)

    FILL_SH(1, off_abbrev, abbrev_off, dabbrev_size);
    FILL_SH(2, off_info,   info_off,   dinfo_size);
    FILL_SH(3, off_line,   line_off,   debug_line_size);
    /* shstrtab = SHT_STRTAB(3) */
    {
        unsigned char *s = sh + 4*shentsize;
        put32(s+0, off_shstr);
        put32(s+4, 3 /*SHT_STRTAB*/);
        put64(s+8, 0);
        put64(s+16,0);
        put64(s+24,shstr_off);
        put64(s+32,shstr_size);
        put32(s+40,0);
        put32(s+44,0);
        put64(s+48,1);
        put64(s+56,0);
    }
    #undef FILL_SH

    *out_len = total;
    return elf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t elf_len = 0;
    unsigned char *elf = build_elf(data, size, &elf_len);
    if (!elf) return 0;

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_v5.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(elf); return 0; }
    fwrite(elf, 1, elf_len, fp);
    fclose(fp);
    free(elf);

    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = &error;

    int fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) { unlink(filename); return 0; }

    int res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
                           &dbg, errp);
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

        int r2 = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
        if (r2 == DW_DLV_OK) {
            int r3 = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (r3 == DW_DLV_OK && cu_die) {

                /* ---- NEW ROUTE: drive the same v5 line table through the
                   dwarf_srclines_b family (a distinct caller of
                   _dwarf_read_line_table_header -> operandmismatch) BEFORE
                   the anchored dwarf_srcfiles call, so on the fixed build the
                   whole thing runs and the fuzzer explores both entries. ---- */
                Dwarf_Unsigned lversion = 0;
                Dwarf_Small table_count = 0;
                Dwarf_Line_Context lcontext = 0;
                Dwarf_Error lerr = 0;
                int sres = dwarf_srclines_b(cu_die, &lversion, &table_count,
                                            &lcontext, &lerr);
                if (sres == DW_DLV_OK && lcontext) {
                    Dwarf_Signed baseindex = 0, file_count = 0, endindex = 0;
                    Dwarf_Error ferr = 0;
                    /* not-yet-exercised supporting read path */
                    dwarf_srclines_files_indexes(lcontext, &baseindex,
                        &file_count, &endindex, &ferr);
                    if (ferr) dwarf_dealloc_error(dbg, ferr);
                    dwarf_srclines_dealloc_b(lcontext);
                    lcontext = 0;
                } else if (sres == DW_DLV_ERROR && lerr) {
                    /* NEW CALL: translate error number to message text,
                       exercising dwarf_errmsg_by_number (not yet exercised). */
                    Dwarf_Unsigned en = dwarf_errno(lerr);
                    char *m = dwarf_errmsg_by_number(en);
                    if (m) { volatile char c = m[0]; (void)c; }
                    dwarf_dealloc_error(dbg, lerr);
                }

                /* ---- ANCHOR: the PoC's own entry, reaching operandmismatch
                   via the v5 header branch. ---- */
                {
                    Dwarf_Signed count = 0;
                    char **srcfiles = 0;
                    Dwarf_Error serr = 0;
                    int sfres = dwarf_srcfiles(cu_die, &srcfiles, &count, &serr);
                    if (sfres == DW_DLV_OK) {
                        for (Dwarf_Signed i = 0; i < count; ++i)
                            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
                    } else if (sfres == DW_DLV_ERROR && serr) {
                        dwarf_dealloc_error(dbg, serr);
                    }
                }
            }
            if (cu_die) dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        }
    } else if (res == DW_DLV_ERROR && error) {
        dwarf_dealloc_error(dbg, error);
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}