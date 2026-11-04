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
 * H3: Drive _dwarf_read_line_table_header along the DWARF5 line-table
 * branch (version=5), where address_size and segment_selector_size are
 * consumed before header_length, shifting where opcode_base sits.
 * operandmismatch then reads opcode_base-1 standard_opcode_lengths
 * bytes without bounding against line_ptr_end.
 *
 * We build a minimal ELF64 container with .debug_abbrev, .debug_info
 * (DWARF5 CU: unit_length, version=5, unit_type=DW_UT_compile,
 * address_size, debug_abbrev_offset; a DW_TAG_compile_unit DIE with
 * DW_AT_stmt_list of form DW_FORM_sec_offset), and .debug_line placed
 * as the last bytes of the section, with the fuzzer controlling
 * opcode_base and trailing bytes.
 *
 * The PoC byte-to-API mapping (data written to a file, dwarf_init_b,
 * next_cu_header_d, siblingof_b, dwarf_srcfiles) is preserved: when the
 * incoming (data,size) already is a valid ELF it is passed through
 * verbatim so the recorded PoC still hits the anchored call. Otherwise
 * we splice fuzz bytes into a scaffolded DWARF5 container to start
 * inside the right dialect.
 */

/* ---- little-endian writers ---- */
static void put16(unsigned char *p, uint16_t v){ p[0]=v; p[1]=v>>8; }
static void put32(unsigned char *p, uint32_t v){ p[0]=v; p[1]=v>>8; p[2]=v>>16; p[3]=v>>24; }
static void put64(unsigned char *p, uint64_t v){ int i; for(i=0;i<8;i++){ p[i]=(unsigned char)(v>>(8*i)); } }

/* Build a minimal DWARF5 ELF64 object into *out (malloc'd). Returns len or 0. */
static size_t build_dwarf5(const uint8_t *fz, size_t fzlen, unsigned char **out)
{
    /* ---- .debug_abbrev ---- */
    /* abbrev code 1: DW_TAG_compile_unit, no children,
       DW_AT_stmt_list DW_FORM_sec_offset, terminator. */
    unsigned char abbrev[32];
    size_t ab = 0;
    abbrev[ab++] = 0x01;                 /* code 1 */
    abbrev[ab++] = 0x11;                 /* DW_TAG_compile_unit */
    abbrev[ab++] = 0x00;                 /* no children */
    abbrev[ab++] = 0x10;                 /* DW_AT_stmt_list */
    abbrev[ab++] = 0x17;                 /* DW_FORM_sec_offset */
    abbrev[ab++] = 0x00;                 /* end of attrs */
    abbrev[ab++] = 0x00;
    abbrev[ab++] = 0x00;                 /* terminating abbrev code 0 */

    /* ---- .debug_info (DWARF5 CU) ----
       unit_length(4), version(2)=5, unit_type(1)=DW_UT_compile(1),
       address_size(1)=8, debug_abbrev_offset(4)=0,
       then DIE: abbrev code 1 (uleb) + DW_AT_stmt_list sec_offset(4)=0 */
    unsigned char info[64];
    size_t in = 0;
    /* leave unit_length slot */
    size_t ul_pos = in; in += 4;
    put16(info+in, 5); in += 2;          /* version */
    info[in++] = 0x01;                   /* DW_UT_compile */
    info[in++] = 8;                      /* address_size */
    put32(info+in, 0); in += 4;          /* debug_abbrev_offset */
    info[in++] = 0x01;                   /* DIE abbrev code 1 */
    put32(info+in, 0); in += 4;          /* DW_AT_stmt_list = offset 0 */
    /* unit_length counts everything after the length field */
    put32(info+ul_pos, (uint32_t)(in - (ul_pos+4)));
    size_t infolen = in;

    /* ---- .debug_line (DWARF5 v5 header) ----
       The fuzzer owns opcode_base and trailing bytes; we truncate the
       section just after opcode_base so opcode_base-1 standard opcode
       length bytes overread the heap buffer.

       Layout:
         unit_length(4)
         version(2) = 5
         address_size(1) = 8
         segment_selector_size(1) = 0
         header_length(4)
         minimum_instruction_length(1)
         maximum_operations_per_instruction(1)   (v4+)
         default_is_stmt(1)
         line_base(1, signed)
         line_range(1)
         opcode_base(1)   <-- fuzzer controlled; then std opcode lengths
                              which we truncate
    */
    unsigned char line[64];
    size_t ln = 0;
    size_t lul_pos = ln; ln += 4;        /* unit_length slot */
    put16(line+ln, 5); ln += 2;          /* version = 5 */
    line[ln++] = 8;                      /* address_size */
    line[ln++] = 0;                      /* segment_selector_size */
    size_t hl_pos = ln; ln += 4;         /* header_length slot */
    size_t prologue_start = ln;
    line[ln++] = 1;                      /* minimum_instruction_length */
    line[ln++] = 1;                      /* maximum_operations_per_instruction */
    line[ln++] = 1;                      /* default_is_stmt */
    line[ln++] = (unsigned char)0xfb;    /* line_base = -5 */
    line[ln++] = 14;                     /* line_range */

    /* opcode_base: take from fuzz bytes if available, else large value */
    unsigned char opcode_base = 13;
    if (fzlen >= 1) {
        opcode_base = fz[0];
    }
    if (opcode_base == 0) opcode_base = 255; /* keep it interesting */
    line[ln++] = opcode_base;            /* opcode_base */

    /* Optionally append a few trailing bytes controlled by fuzzer, but
       keep the section short so opcode_base-1 std-opcode-length reads
       run past the end. */
    size_t trailing = 0;
    if (fzlen > 1) {
        trailing = fzlen - 1;
        if (trailing > 4) trailing = 4;  /* deliberately too few */
        size_t i;
        for (i = 0; i < trailing; i++) {
            if (ln >= sizeof(line)) break;
            line[ln++] = fz[1 + i];
        }
    }

    /* header_length = bytes from after header_length field to end of
       what we emitted (prologue). This can be larger than what exists. */
    put32(line+hl_pos, (uint32_t)(ln - prologue_start));
    /* unit_length counts everything after the length field. Set it so
       line_ptr_end points at (or beyond) the small buffer end. */
    put32(line+lul_pos, (uint32_t)(ln - (lul_pos+4)));
    size_t linelen = ln;

    /* ---- section headers (ELF64) ----
       We need: NULL, .debug_abbrev, .debug_info, .debug_line, .shstrtab */
    const char shstr[] = "\0.debug_abbrev\0.debug_info\0.debug_line\0.shstrtab\0";
    size_t shstrlen = sizeof(shstr);     /* includes final terminators */
    /* offsets into shstr */
    uint32_t off_abbrev = 1;
    uint32_t off_info   = 1 + 14;        /* after ".debug_abbrev\0" */
    uint32_t off_line   = off_info + 12; /* after ".debug_info\0" */
    uint32_t off_shstr  = off_line + 12; /* after ".debug_line\0" */

    size_t ehsize = 64;
    size_t shentsize = 64;
    size_t nsh = 5;

    /* layout data after header */
    size_t off = ehsize;
    size_t abbrev_off = off; off += ab;
    size_t info_off   = off; off += infolen;
    size_t line_off   = off; off += linelen;
    size_t shstr_off  = off; off += shstrlen;
    /* align section header table to 8 */
    while (off & 7) off++;
    size_t shoff = off;
    size_t total = shoff + nsh*shentsize;

    unsigned char *buf = (unsigned char *)calloc(1, total);
    if (!buf) return 0;

    /* ELF header */
    buf[0]=0x7f; buf[1]='E'; buf[2]='L'; buf[3]='F';
    buf[4]=2;    /* ELFCLASS64 */
    buf[5]=1;    /* ELFDATA2LSB */
    buf[6]=1;    /* EV_CURRENT */
    put16(buf+16, 1);        /* e_type = ET_REL */
    put16(buf+18, 0x3e);     /* e_machine = x86-64 */
    put32(buf+20, 1);        /* e_version */
    put64(buf+24, 0);        /* e_entry */
    put64(buf+32, 0);        /* e_phoff */
    put64(buf+40, shoff);    /* e_shoff */
    put32(buf+48, 0);        /* e_flags */
    put16(buf+52, ehsize);   /* e_ehsize */
    put16(buf+54, 0);        /* e_phentsize */
    put16(buf+56, 0);        /* e_phnum */
    put16(buf+58, shentsize);/* e_shentsize */
    put16(buf+60, nsh);      /* e_shnum */
    put16(buf+62, 4);        /* e_shstrndx = .shstrtab index */

    /* section data */
    memcpy(buf+abbrev_off, abbrev, ab);
    memcpy(buf+info_off,   info,   infolen);
    memcpy(buf+line_off,   line,   linelen);
    memcpy(buf+shstr_off,  shstr,  shstrlen);

    /* section header writer */
    #define SH(idx,name,type,flags,addr,offv,sz,link,inff,align,entsz) do { \
        unsigned char *s = buf + shoff + (idx)*shentsize; \
        put32(s+0,(name)); put32(s+4,(type)); put64(s+8,(flags)); \
        put64(s+16,(addr)); put64(s+24,(offv)); put64(s+32,(sz)); \
        put32(s+40,(link)); put32(s+44,(inff)); put64(s+48,(align)); \
        put64(s+56,(entsz)); } while(0)

    /* 0: NULL (already zero) */
    /* 1: .debug_abbrev  SHT_PROGBITS=1 */
    SH(1, off_abbrev, 1, 0, 0, abbrev_off, ab,      0, 0, 1, 0);
    /* 2: .debug_info */
    SH(2, off_info,   1, 0, 0, info_off,   infolen, 0, 0, 1, 0);
    /* 3: .debug_line */
    SH(3, off_line,   1, 0, 0, line_off,   linelen, 0, 0, 1, 0);
    /* 4: .shstrtab  SHT_STRTAB=3 */
    SH(4, off_shstr,  3, 0, 0, shstr_off,  shstrlen,0, 0, 1, 0);
    #undef SH

    *out = buf;
    return total;
}

static int looks_like_elf(const uint8_t *d, size_t n)
{
    return n >= 4 && d[0]==0x7f && d[1]=='E' && d[2]=='L' && d[3]=='F';
}

/* consume one CU and drive it into the line-table header region */
static void exercise_srcfiles(Dwarf_Debug dbg)
{
    Dwarf_Error err = 0;
    Dwarf_Error *errp = &err;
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
    int res;
    int guard = 0;

    memset(&type_signature, 0, sizeof(type_signature));

    while (guard++ < 8) {
        res = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp,
            &abbrev_offset, &address_size, &length_size,
            &extension_size, &type_signature, &typeoffset,
            &next_cu_header_offset, &header_cu_type, errp);
        if (res != DW_DLV_OK) {
            if (err) { dwarf_dealloc_error(dbg, err); err = 0; }
            break;
        }

        Dwarf_Die cu_die = 0;
        res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (res == DW_DLV_OK && cu_die) {
            /* Route 1: dwarf_srcfiles -> _dwarf_read_line_table_header
               -> operandmismatch (the anchored call). */
            Dwarf_Signed count = 0;
            char **srcfiles = 0;
            int r = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
            if (r == DW_DLV_OK) {
                Dwarf_Signed i;
                for (i = 0; i < count; ++i) {
                    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                }
                dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
            } else if (err) {
                dwarf_dealloc_error(dbg, err); err = 0;
            }

            /* Route 2 (sibling entry into the same region via a
               different internal caller: _dwarf_internal_srclines). */
            {
                Dwarf_Unsigned lversion = 0;
                Dwarf_Small table_count = 0;
                Dwarf_Line_Context lcontext = 0;
                int sres = dwarf_srclines_b(cu_die, &lversion,
                    &table_count, &lcontext, errp);
                if (sres == DW_DLV_OK) {
                    Dwarf_Line *linebuf = 0;
                    Dwarf_Signed lc = 0;
                    int fr = dwarf_srclines_from_linecontext(lcontext,
                        &linebuf, &lc, errp);
                    (void)fr;
                    if (fr == DW_DLV_ERROR && err) {
                        dwarf_dealloc_error(dbg, err); err = 0;
                    }
                    /* Route 2b: a region API not exercised directly by
                       the reference harness path for this input: the
                       file-indexes query over the line context. */
                    {
                        Dwarf_Signed baseindex = 0, fcount = 0, endindex = 0;
                        int ir = dwarf_srclines_files_indexes(lcontext,
                            &baseindex, &fcount, &endindex, errp);
                        (void)ir;
                        if (ir == DW_DLV_ERROR && err) {
                            dwarf_dealloc_error(dbg, err); err = 0;
                        }
                    }
                    dwarf_srclines_dealloc_b(lcontext);
                } else if (err) {
                    dwarf_dealloc_error(dbg, err); err = 0;
                }
            }

            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        } else if (err) {
            dwarf_dealloc_error(dbg, err); err = 0;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned char *built = 0;
    const uint8_t *elfbytes;
    size_t elflen;

    if (looks_like_elf(data, size)) {
        /* Preserve the recorded PoC's exact byte-to-API mapping. */
        elfbytes = data;
        elflen = size;
    } else {
        /* Scaffold a DWARF5 container and splice fuzz bytes into the
           line-table opcode_base / trailing region. */
        size_t n = build_dwarf5(data, size, &built);
        if (!n) return 0;
        elfbytes = built;
        elflen = n;
    }

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h3.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(built); return 0; }
    fwrite(elfbytes, 1, elflen, fp);
    fclose(fp);

    Dwarf_Debug dbg = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;
    int res;

    int fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd != -1) {
        res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
            &dbg, errp);
        if (res == DW_DLV_OK) {
            exercise_srcfiles(dbg);
        }
        dwarf_finish(dbg);
        close(fuzz_fd);
    }
    unlink(filename);
    free(built);
    return 0;
}