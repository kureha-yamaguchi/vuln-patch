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

/* examplee: identical body to the reference harness so the PoC's
   byte-to-API mapping (dwarf_srcfiles on the first CU DIE) is preserved. */
static int examplee(Dwarf_Debug dbg, Dwarf_Die somedie, Dwarf_Error *error) {
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = 0;

    res = dwarf_srcfiles(somedie, &srcfiles, &count, error);
    if (res != DW_DLV_OK) {
        return res;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    return DW_DLV_OK;
}

/*
 * Run the reference flow: init from file, first CU, first DIE, dwarf_srcfiles.
 * This is the anchored path that the recorded PoC drives.
 */
static void run_flow(const uint8_t *buf, size_t buflen) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return;
    }
    if (buflen) {
        fwrite(buf, buflen, 1, fp);
    }
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd != -1) {
        res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
                           &dbg, errp);
        if (res == DW_DLV_OK) {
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
            int r2 = 0;
            static const Dwarf_Sig8 zerosignature;

            type_signature = zerosignature;
            r2 = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (r2 == DW_DLV_OK) {
                r2 = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (r2 == DW_DLV_OK) {
                    examplee(dbg, cu_die, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                }
            }
        }
    }
    free(errp);
    dwarf_finish(dbg);
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
}

/* ---------- little-endian writers ---------- */
static void w2(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void w4(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}
static void w8(unsigned char *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = (unsigned char)((v >> (8 * i)) & 0xff);
    }
}

/*
 * Build an ELF64 container holding .debug_abbrev, .debug_info and
 * .debug_line, where the CU uses DWARF v5 and DW_AT_stmt_list
 * (DW_FORM_sec_offset) points at a v5 line-table unit. The prologue
 * fields that drive operandmismatch (version=5, address_size,
 * segment_selector_size, prologue_length, minimum_instruction_length,
 * opcode_base / standard_opcode_lengths) are spliced from the fuzz
 * bytes so libFuzzer can drive the unchecked opcode-count read.
 *
 * Returns a malloc'd buffer (caller frees) or NULL. *out_len set on success.
 */
static unsigned char *build_v5_elf(const uint8_t *data, size_t size,
                                   size_t *out_len) {
    /* Carve controlling fields from the fuzz bytes. */
    unsigned char addr_size = 8;
    unsigned char seg_sel   = 0;
    unsigned char min_inst  = 1;
    unsigned char max_ops   = 1;
    unsigned char default_is_stmt = 1;
    unsigned char line_base = 1;   /* signed byte, raw */
    unsigned char line_range = 1;
    unsigned char opcode_base = 13; /* drives check_count = opcode_base-1 */
    unsigned char hdr_len_lo = 0;   /* low byte of prologue_length tweak */

    if (size >= 1)  addr_size       = data[0];
    if (size >= 2)  seg_sel         = data[1];
    if (size >= 3)  min_inst        = data[2];
    if (size >= 4)  max_ops         = data[3];
    if (size >= 5)  default_is_stmt = data[4];
    if (size >= 6)  line_base       = data[5];
    if (size >= 7)  line_range      = data[6];
    if (size >= 8)  opcode_base     = data[7];
    if (size >= 9)  hdr_len_lo      = data[8];

    /* Tail of fuzz input becomes the standard_opcode_lengths array and
       the remaining prologue/program bytes. This is the buffer that
       operandmismatch over-reads when opcode_base is large and the
       bytes run out. */
    const uint8_t *tail = (size > 9) ? data + 9 : data;
    size_t taillen = (size > 9) ? size - 9 : 0;

    /* ---- .debug_line section body (v5 unit) ---- */
    /* Layout (32-bit DWARF):
         unit_length (4)
         version (2) = 5
         address_size (1)
         segment_selector_size (1)
         header_length (4)  (== prologue_length)
         minimum_instruction_length (1)
         maximum_operations_per_instruction (1)
         default_is_stmt (1)
         line_base (1)
         line_range (1)
         opcode_base (1)
         standard_opcode_lengths[opcode_base-1]
         ... directory/file tables ...
    */
    size_t std_count = (opcode_base == 0) ? 0u : (unsigned)(opcode_base - 1);

    /* The prologue portion after header_length field. We intentionally
       keep the actual provided standard_opcode_lengths short relative to
       opcode_base so the loop over check_count can run off the end -- but
       the library computes header_length from our value, so we give
       libFuzzer control of header_length to let it mismatch the buffer. */

    /* Build prologue payload from tail bytes. */
    unsigned char prologue_fixed[6];
    prologue_fixed[0] = min_inst;
    prologue_fixed[1] = max_ops;
    prologue_fixed[2] = default_is_stmt;
    prologue_fixed[3] = line_base;
    prologue_fixed[4] = line_range;
    prologue_fixed[5] = opcode_base;

    /* standard_opcode_lengths come from tail; if tail is short, provide
       whatever is available (possibly fewer than std_count), letting the
       downstream reader over-read. */
    size_t supplied = taillen;
    if (supplied > 256) supplied = 256;

    /* Assemble the bytes that follow header_length. */
    size_t after_hl_len = sizeof(prologue_fixed) + std_count + 16;
    /* add a little directory/file scaffold space */
    unsigned char *after_hl = (unsigned char *)calloc(1, after_hl_len + 32);
    if (!after_hl) return NULL;
    size_t p = 0;
    memcpy(after_hl + p, prologue_fixed, sizeof(prologue_fixed));
    p += sizeof(prologue_fixed);
    for (size_t i = 0; i < std_count; ++i) {
        after_hl[p + i] = (i < supplied) ? tail[i] : (unsigned char)i;
    }
    p += std_count;
    /* v5 directory_entry_format_count = 0, directories_count = 0,
       file_name_entry_format_count = 0, file_names_count = 0 */
    after_hl[p++] = 0; /* dir format count */
    after_hl[p++] = 0; /* dir count (uleb) */
    after_hl[p++] = 0; /* file format count */
    after_hl[p++] = 0; /* file count (uleb) */
    size_t after_hl_used = p;

    /* header_length = bytes from just after header_length field up to the
       end of the prologue. Let the fuzzer perturb it by hdr_len_lo so the
       computed opcode table boundary can disagree with the real buffer. */
    uint32_t header_length = (uint32_t)after_hl_used;
    header_length ^= (uint32_t)hdr_len_lo; /* fuzzer-controlled skew */

    /* fixed part after unit_length: version..segment_selector_size..header_length */
    /* version(2)+addr(1)+seg(1)+header_length(4) = 8, plus after_hl_used */
    size_t post_len = 2 + 1 + 1 + 4 + after_hl_used;
    uint32_t unit_length = (uint32_t)post_len;

    size_t dl_size = 4 + post_len;
    unsigned char *dl = (unsigned char *)calloc(1, dl_size + 16);
    if (!dl) { free(after_hl); return NULL; }
    {
        size_t q = 0;
        w4(dl + q, unit_length);                q += 4;
        w2(dl + q, 5 /* DW_LINE_VERSION5 */);   q += 2;
        dl[q++] = addr_size;
        dl[q++] = seg_sel;
        w4(dl + q, header_length);              q += 4;
        memcpy(dl + q, after_hl, after_hl_used); q += after_hl_used;
    }
    free(after_hl);

    /* ---- .debug_abbrev ----
       One abbrev: code 1, tag DW_TAG_compile_unit, has children=0,
       attr DW_AT_stmt_list / DW_FORM_sec_offset, terminator (0,0),
       end of abbrevs (0). */
    unsigned char abbrev[16];
    size_t a = 0;
    abbrev[a++] = 1;                 /* abbrev code */
    abbrev[a++] = 0x11;              /* DW_TAG_compile_unit */
    abbrev[a++] = 0;                 /* DW_CHILDREN_no */
    abbrev[a++] = 0x10;              /* DW_AT_stmt_list */
    abbrev[a++] = 0x17;             /* DW_FORM_sec_offset */
    abbrev[a++] = 0;                 /* attr terminator */
    abbrev[a++] = 0;
    abbrev[a++] = 0;                 /* end of abbrevs */
    size_t abbrev_size = a;

    /* ---- .debug_info ----
       32-bit DWARF v5 CU header:
         unit_length(4) version(2)=5 unit_type(1)=DW_UT_compile(1)
         address_size(1) debug_abbrev_offset(4)
         then DIE: abbrev code (uleb)=1, DW_AT_stmt_list sec_offset(4)=0
    */
    unsigned char info[64];
    size_t s = 0;
    /* reserve unit_length slot */
    size_t ul_pos = s; s += 4;
    w2(info + s, 5); s += 2;            /* version */
    info[s++] = 1;                     /* DW_UT_compile */
    info[s++] = addr_size ? addr_size : 8; /* address_size */
    w4(info + s, 0); s += 4;            /* debug_abbrev_offset */
    info[s++] = 1;                     /* DIE abbrev code 1 */
    w4(info + s, 0); s += 4;            /* DW_AT_stmt_list = offset 0 */
    uint32_t info_unit_len = (uint32_t)(s - (ul_pos + 4));
    w4(info + ul_pos, info_unit_len);
    size_t info_size = s;

    /* ---- ELF64 assembly ----
       We lay out: ehdr, then section data, then shdrs, then shstrtab. */
    const char *shstr =
        "\0.shstrtab\0.debug_abbrev\0.debug_info\0.debug_line\0";
    /* compute offsets of each name within shstr */
    size_t off_shstrtab   = 1;                 /* ".shstrtab" */
    size_t off_abbrev     = off_shstrtab + strlen(".shstrtab") + 1;
    size_t off_info       = off_abbrev   + strlen(".debug_abbrev") + 1;
    size_t off_line       = off_info     + strlen(".debug_info") + 1;
    size_t shstr_size     = off_line     + strlen(".debug_line") + 1;

    const size_t EHSZ = 64;
    const size_t SHSZ = 64;
    const int NSEC = 5; /* null, abbrev, info, line, shstrtab */

    size_t off = EHSZ;
    size_t abbrev_off = off; off += abbrev_size;
    size_t info_off   = off; off += info_size;
    size_t line_off   = off; off += dl_size;
    size_t shstr_off  = off; off += shstr_size;
    /* align section header table to 8 */
    if (off % 8) off += 8 - (off % 8);
    size_t shoff = off;
    size_t total = shoff + (size_t)NSEC * SHSZ;

    unsigned char *elf = (unsigned char *)calloc(1, total);
    if (!elf) { free(dl); return NULL; }

    /* ELF header */
    elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 2;   /* ELFCLASS64 */
    elf[5] = 1;   /* ELFDATA2LSB */
    elf[6] = 1;   /* EV_CURRENT */
    w2(elf + 16, 1);          /* e_type = ET_REL */
    w2(elf + 18, 0x3e);       /* e_machine = x86-64 */
    w4(elf + 20, 1);          /* e_version */
    w8(elf + 24, 0);          /* e_entry */
    w8(elf + 32, 0);          /* e_phoff */
    w8(elf + 40, shoff);      /* e_shoff */
    w4(elf + 48, 0);          /* e_flags */
    w2(elf + 52, (uint16_t)EHSZ);   /* e_ehsize */
    w2(elf + 54, 0);          /* e_phentsize */
    w2(elf + 56, 0);          /* e_phnum */
    w2(elf + 58, (uint16_t)SHSZ);   /* e_shentsize */
    w2(elf + 60, (uint16_t)NSEC);   /* e_shnum */
    w2(elf + 62, (uint16_t)(NSEC - 1)); /* e_shstrndx (shstrtab index) */

    /* section payloads */
    memcpy(elf + abbrev_off, abbrev, abbrev_size);
    memcpy(elf + info_off, info, info_size);
    memcpy(elf + line_off, dl, dl_size);
    memcpy(elf + shstr_off, shstr, shstr_size);

    /* section headers */
    /* helper to write one shdr */
    #define WR_SHDR(idx, name_off, type, flags, addr, foff, fsize, link, infoi, align, entsz) \
        do { unsigned char *sh = elf + shoff + (size_t)(idx) * SHSZ; \
             w4(sh + 0, (uint32_t)(name_off)); \
             w4(sh + 4, (uint32_t)(type)); \
             w8(sh + 8, (uint64_t)(flags)); \
             w8(sh + 16, (uint64_t)(addr)); \
             w8(sh + 24, (uint64_t)(foff)); \
             w8(sh + 32, (uint64_t)(fsize)); \
             w4(sh + 40, (uint32_t)(link)); \
             w4(sh + 44, (uint32_t)(infoi)); \
             w8(sh + 48, (uint64_t)(align)); \
             w8(sh + 56, (uint64_t)(entsz)); \
        } while (0)

    /* 0: null */
    WR_SHDR(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    /* 1: .debug_abbrev (SHT_PROGBITS=1) */
    WR_SHDR(1, off_abbrev, 1, 0, 0, abbrev_off, abbrev_size, 0, 0, 1, 0);
    /* 2: .debug_info */
    WR_SHDR(2, off_info, 1, 0, 0, info_off, info_size, 0, 0, 1, 0);
    /* 3: .debug_line */
    WR_SHDR(3, off_line, 1, 0, 0, line_off, dl_size, 0, 0, 1, 0);
    /* 4: .shstrtab (SHT_STRTAB=3) */
    WR_SHDR(4, off_shstrtab, 3, 0, 0, shstr_off, shstr_size, 0, 0, 1, 0);
    #undef WR_SHDR

    free(dl);
    *out_len = total;
    return elf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Anchor: if the input already looks like an ELF file (the recorded
       PoC does), feed it to the API exactly as the reference harness
       does, preserving the byte-to-API mapping that made the PoC a valid
       seed. This keeps the known v2 crash reachable. */
    int looks_like_elf = (size >= 4 &&
                          data[0] == 0x7f && data[1] == 'E' &&
                          data[2] == 'L' && data[3] == 'F');

    if (looks_like_elf) {
        run_flow(data, size);
        return 0;
    }

    /* Explore: build a DWARF v5 line-table container from the fuzz bytes
       and drive it through the same dwarf_srcfiles ->
       _dwarf_read_line_table_header -> operandmismatch chain, but via the
       v5 header branch (distinct prologue parse: address_size +
       segment_selector_size read before the opcode table). The fields
       that control check_count / the opcode table size are carved from
       (data,size) and NOT clamped to safe values. */
    size_t elf_len = 0;
    unsigned char *elf = build_v5_elf(data, size, &elf_len);
    if (!elf) {
        return 0;
    }
    run_flow(elf, elf_len);
    free(elf);
    return 0;
}