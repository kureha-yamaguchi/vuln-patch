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
 * H8: _dwarf_decode_line_udata_form.
 *
 * Route: build (or mutate) an ELF whose .debug_line is a DWARF line
 * version 5 header whose directory/file entry-format table advertises
 * DW_FORM_udata entries, truncated near the section end so the ULEB
 * decode walks past line_ptr_end.  We drive the parsed DIE through
 * dwarf_srclines_b and then through dwarf_srclines_files_indexes /
 * dwarf_srclines_files_data_b, which forces the v5 file-entry format
 * decode (including _dwarf_decode_line_udata_form) and ultimately
 * reaches _dwarf_read_line_table_header / operandmismatch.
 *
 * We open a NEW route by:
 *  - exercising dwarf_srclines_files_indexes on every sibling DIE,
 *  - adding a metamorphic oracle on the file index counts, and
 *  - synthesising the v5 container in-harness so the fuzzer starts
 *    inside the right dialect rather than discovering it from the PoC.
 */

static void le16(unsigned char *p, unsigned v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void le32(unsigned char *p, unsigned long v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}
static void le64(unsigned char *p, unsigned long long v)
{
    int i;
    for (i = 0; i < 8; ++i) {
        p[i] = (unsigned char)((v >> (8 * i)) & 0xff);
    }
}

/*
 * Drive one DIE tree through the line-table readers, exercising the
 * file-index path (dwarf_srclines_files_indexes) that the existing
 * harnesses do not combine with this entry.
 */
static void drive_die(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error e2 = 0;
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    int res;

    /* Anchor: the recorded-PoC path. */
    res = dwarf_srcfiles(die, &srcfiles, &count, &e2);
    if (res == DW_DLV_OK) {
        Dwarf_Signed i;
        for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    } else if (res == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, e2);
        e2 = 0;
    }

    /* New route: v5 file-entry decode via srclines + files_indexes. */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        Dwarf_Error e3 = 0;

        res = dwarf_srclines_b(die, &version, &table_count, &context, &e3);
        if (res == DW_DLV_OK && context) {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            Dwarf_Error e4 = 0;
            int ir = dwarf_srclines_files_indexes(context, &baseindex,
                &file_count, &endindex, &e4);
            if (ir == DW_DLV_OK) {
                /* Metamorphic oracle: the reported file range must be
                   self-consistent.  Any correct implementation keeps
                   endindex == baseindex + file_count (half-open range
                   convention in libdwarf v5).  A fix that merely
                   clamps a count without updating the end index would
                   be caught here, and a wild count derived from the
                   header would blow this relation. */
                if (file_count < 0 ||
                    baseindex < 0 ||
                    endindex < baseindex ||
                    (endindex - baseindex) != file_count) {
                    fprintf(stderr,
                        "[oracle:v5-file-index] base=%lld count=%lld "
                        "end=%lld inconsistent\n",
                        (long long)baseindex,
                        (long long)file_count,
                        (long long)endindex);
                    abort();
                }
                /* Pull each file entry so the udata/string form
                   decoders are actually walked for every index. */
                {
                    Dwarf_Signed fi;
                    for (fi = baseindex; fi < endindex; ++fi) {
                        Dwarf_Unsigned dirx = 0;
                        Dwarf_Unsigned mtime = 0;
                        Dwarf_Unsigned flength = 0;
                        Dwarf_Form_Data16 *md5 = 0;
                        const char *name = 0;
                        Dwarf_Error e5 = 0;
                        int fr = dwarf_srclines_files_data_b(context, fi,
                            &name, &dirx, &mtime, &flength, &md5, &e5);
                        if (fr == DW_DLV_ERROR) {
                            dwarf_dealloc_error(dbg, e5);
                            e5 = 0;
                        }
                    }
                }
            } else if (ir == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, e4);
                e4 = 0;
            }
            dwarf_srclines_dealloc_b(context);
            context = 0;
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, e3);
            e3 = 0;
        }
    }
}

/*
 * Build a minimal ELF64 little-endian object carrying a single
 * .debug_line section (DWARF line v5 with DW_FORM_udata entry formats)
 * plus a tiny .debug_info + .debug_abbrev so a CU/DIE exists with a
 * DW_AT_stmt_list pointing at offset 0 of .debug_line.
 *
 * The fuzzer owns the ULEB/udata bytes of the v5 prologue entry-format
 * tables and the trailing region so it can drive check_count /
 * directory_entry_format_count / file_name_entry_format_count past the
 * actual section length.  Returns a malloc'd buffer; caller frees.
 */
static unsigned char *build_v5_elf(const uint8_t *data, size_t size,
    size_t *out_len)
{
    /* Section layout we emit:
         [0]  (null)
         [1]  .debug_info
         [2]  .debug_abbrev
         [3]  .debug_line
         [4]  .shstrtab
    */
    static const char shstr[] =
        "\0.debug_info\0.debug_abbrev\0.debug_line\0.shstrtab\0";
    const size_t shstr_len = sizeof(shstr);

    /* --- .debug_abbrev: one CU DIE (DW_TAG_compile_unit) with
           DW_AT_stmt_list (DW_FORM_sec_offset). --- */
    unsigned char abbrev[16];
    size_t abbrev_len = 0;
    abbrev[abbrev_len++] = 0x01;            /* abbrev code 1 */
    abbrev[abbrev_len++] = 0x11;            /* DW_TAG_compile_unit */
    abbrev[abbrev_len++] = 0x00;            /* no children */
    abbrev[abbrev_len++] = 0x10;            /* DW_AT_stmt_list */
    abbrev[abbrev_len++] = 0x17;            /* DW_FORM_sec_offset */
    abbrev[abbrev_len++] = 0x00;            /* end of attrs */
    abbrev[abbrev_len++] = 0x00;            /* end of attrs value */
    abbrev[abbrev_len++] = 0x00;            /* end of abbrev table */

    /* --- .debug_info: one v4 CU, 32-bit, that references the DIE. --- */
    unsigned char info[32];
    size_t info_body = 0;
    /* body after the initial length field */
    unsigned char infobody[32];
    le16(&infobody[info_body], 4); info_body += 2;        /* version 4 */
    le32(&infobody[info_body], 0); info_body += 4;        /* abbrev off */
    infobody[info_body++] = 8;                            /* addr size */
    infobody[info_body++] = 0x01;                         /* abbrev code */
    le32(&infobody[info_body], 0); info_body += 4;        /* stmt_list=0 */
    {
        size_t il = 0;
        le32(&info[il], (unsigned long)info_body); il += 4; /* length */
        memcpy(&info[il], infobody, info_body);
        il += info_body;
        info_body = il;
    }

    /* --- .debug_line: DWARF line version 5 prologue with DW_FORM_udata
           entry formats; truncated near the end so the udata decode
           runs off line_ptr_end.  Fuzzer bytes fill the entry-format
           and count regions. --- */
    unsigned char line[512];
    size_t lp = 0;
    size_t total_pos;
    size_t after_len;
    size_t plen_pos;
    size_t after_plen;

    /* reserve initial length (32-bit) */
    total_pos = lp; lp += 4;
    after_len = lp;

    le16(&line[lp], 5); lp += 2;       /* version 5 */
    line[lp++] = 8;                    /* address_size */
    line[lp++] = 0;                    /* segment_selector_size */

    /* header_length (prologue_length), 32-bit; patch later */
    plen_pos = lp; lp += 4;
    after_plen = lp;

    line[lp++] = 1;                    /* minimum_instruction_length */
    line[lp++] = 1;                    /* maximum_ops_per_instruction */
    line[lp++] = 1;                    /* default_is_stmt */
    line[lp++] = (unsigned char)(-5 & 0xff); /* line_base */
    line[lp++] = 14;                   /* line_range */
    line[lp++] = 13;                   /* opcode_base */
    /* standard_opcode_lengths[opcode_base-1] = 12 entries.
       The fuzzer owns these so it can make the subsequent
       operandmismatch comparison see a mismatched/oversized table. */
    {
        int k;
        for (k = 0; k < 12; ++k) {
            unsigned char v = 0;
            if ((size_t)k < size) {
                v = data[k];
            }
            line[lp++] = v;
        }
    }

    /* directory_entry_format_count = 1 */
    line[lp++] = 1;
    /* one format pair: content type DW_LNCT_path(1), form DW_FORM_udata(0x0f)
       -- the fuzzer can mutate the form byte to pick string/data16/udata. */
    line[lp++] = 0x01;                 /* DW_LNCT_path */
    {
        unsigned char form = 0x0f;     /* DW_FORM_udata */
        if (size > 12) {
            form = data[12];
        }
        line[lp++] = form;
    }
    /* directories_count (ULEB) -- fuzzer owns this to inflate the
       count beyond remaining bytes. */
    {
        unsigned char cnt = 2;
        if (size > 13) {
            cnt = data[13];
        }
        line[lp++] = (unsigned char)(cnt & 0x7f); /* single-byte ULEB */
    }
    /* directory entries: udata values; fuzzer fills remaining payload. */
    {
        size_t avail = (size > 14) ? (size - 14) : 0;
        size_t take = avail;
        /* leave room in the buffer */
        if (take > (sizeof(line) - lp - 8)) {
            take = sizeof(line) - lp - 8;
        }
        memcpy(&line[lp], data + 14, take);
        lp += take;
    }

    /* file_name_entry_format_count = 1 */
    line[lp++] = 1;
    line[lp++] = 0x01;                 /* DW_LNCT_path */
    line[lp++] = 0x0f;                 /* DW_FORM_udata */
    /* file_names_count: deliberately inflated single-byte ULEB so the
       udata decode is asked for more entries than the truncated
       section holds. */
    line[lp++] = 0x7f;

    /* NOTE: we intentionally do NOT append the 0x7f advertised udata
       file entries -- truncation near the section end is the point. */

    /* patch header_length = bytes from after_plen to current lp */
    le32(&line[plen_pos], (unsigned long)(lp - after_plen));
    /* patch initial length = bytes from after_len to current lp */
    le32(&line[total_pos], (unsigned long)(lp - after_len));

    size_t line_len = lp;
    size_t info_len = info_body;

    /* --- assemble ELF64 --- */
    const size_t ehsize = 64;
    const size_t shentsize = 64;
    const size_t num_sh = 5;

    size_t off = ehsize;
    size_t info_off = off;   off += info_len;
    size_t abbrev_off = off; off += abbrev_len;
    size_t line_off = off;   off += line_len;
    size_t shstr_off = off;  off += shstr_len;
    /* align section header table */
    if (off & 7) off += 8 - (off & 7);
    size_t shoff = off;
    size_t total = shoff + num_sh * shentsize;

    unsigned char *buf = (unsigned char *)calloc(1, total);
    if (!buf) {
        return 0;
    }

    /* ELF header */
    buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 2;    /* ELFCLASS64 */
    buf[5] = 1;    /* ELFDATA2LSB */
    buf[6] = 1;    /* EV_CURRENT */
    le16(&buf[16], 1);          /* e_type = ET_REL */
    le16(&buf[18], 0x3e);       /* e_machine = x86-64 */
    le32(&buf[20], 1);          /* e_version */
    le64(&buf[40], (unsigned long long)shoff); /* e_shoff */
    le16(&buf[52], (unsigned)ehsize);          /* e_ehsize */
    le16(&buf[58], (unsigned)shentsize);       /* e_shentsize */
    le16(&buf[60], (unsigned)num_sh);          /* e_shnum */
    le16(&buf[62], 4);          /* e_shstrndx */

    memcpy(buf + info_off, info, info_len);
    memcpy(buf + abbrev_off, abbrev, abbrev_len);
    memcpy(buf + line_off, line, line_len);
    memcpy(buf + shstr_off, shstr, shstr_len);

    /* name offsets within shstrtab */
    unsigned name_info = 1;
    unsigned name_abbrev = (unsigned)(1 + strlen(".debug_info") + 1);
    unsigned name_line =
        (unsigned)(name_abbrev + strlen(".debug_abbrev") + 1);
    unsigned name_shstr =
        (unsigned)(name_line + strlen(".debug_line") + 1);

    unsigned char *sh = buf + shoff;
    /* [0] null section already zeroed */
    /* [1] .debug_info */
    {
        unsigned char *s = sh + 1 * shentsize;
        le32(&s[0], name_info);
        le32(&s[4], 1);              /* SHT_PROGBITS */
        le64(&s[24], info_off);
        le64(&s[32], info_len);
        le64(&s[48], 1);            /* addralign */
    }
    /* [2] .debug_abbrev */
    {
        unsigned char *s = sh + 2 * shentsize;
        le32(&s[0], name_abbrev);
        le32(&s[4], 1);
        le64(&s[24], abbrev_off);
        le64(&s[32], abbrev_len);
        le64(&s[48], 1);
    }
    /* [3] .debug_line */
    {
        unsigned char *s = sh + 3 * shentsize;
        le32(&s[0], name_line);
        le32(&s[4], 1);
        le64(&s[24], line_off);
        le64(&s[32], line_len);
        le64(&s[48], 1);
    }
    /* [4] .shstrtab */
    {
        unsigned char *s = sh + 4 * shentsize;
        le32(&s[0], name_shstr);
        le32(&s[4], 3);              /* SHT_STRTAB */
        le64(&s[24], shstr_off);
        le64(&s[32], shstr_len);
        le64(&s[48], 1);
    }

    *out_len = total;
    return buf;
}

/* Run one in-memory ELF image through libdwarf and drive every CU/DIE. */
static void run_image(const unsigned char *img, size_t len)
{
    char filename[256];
    FILE *fp;
    int fd;
    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    int res;

    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h8.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return;
    }
    if (len) {
        fwrite(img, len, 1, fp);
    }
    fclose(fp);

    fd = open(filename, O_RDONLY);
    if (fd == -1) {
        unlink(filename);
        return;
    }

    res = dwarf_init_b(fd, DW_GROUPNUMBER_ANY, 0, 0, &dbg, 0);
    if (res == DW_DLV_OK) {
        for (;;) {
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
            int cres;

            memset(&type_signature, 0, sizeof(type_signature));
            cres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, &error);
            if (cres != DW_DLV_OK) {
                if (cres == DW_DLV_ERROR) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                break;
            }
            cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
            if (cres == DW_DLV_OK && cu_die) {
                drive_die(dbg, cu_die);

                /* also walk one level of children */
                {
                    Dwarf_Die child = 0;
                    int chr = dwarf_child(cu_die, &child, &error);
                    if (chr == DW_DLV_OK && child) {
                        drive_die(dbg, child);
                        dwarf_dealloc(dbg, child, DW_DLA_DIE);
                    } else if (chr == DW_DLV_ERROR) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                }
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            } else if (cres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }
        dwarf_finish(dbg);
    } else if (res == DW_DLV_ERROR) {
        /* dbg may be unusable; nothing further to free safely. */
    }

    close(fd);
    unlink(filename);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /*
     * Primary (anchor-compatible) route: if the input already looks
     * like an ELF, feed it verbatim so the recorded PoC and its
     * mutations reach the same srcfiles path exactly as the reference
     * harness maps bytes -> file.
     */
    if (size >= 4 &&
        data[0] == 0x7f && data[1] == 'E' &&
        data[2] == 'L' && data[3] == 'F') {
        run_image(data, size);
        return 0;
    }

    /*
     * Otherwise synthesise the v5 .debug_line container in-harness so
     * the fuzzer starts inside the DWARF line v5 / DW_FORM_udata
     * dialect and drives _dwarf_decode_line_udata_form directly.  The
     * fuzz bytes own the standard-opcode table, the entry-format form
     * bytes and the directory/file counts (not clamped).
     */
    {
        size_t img_len = 0;
        unsigned char *img = build_v5_elf(data, size, &img_len);
        if (img) {
            run_image(img, img_len);
            free(img);
        }
    }
    return 0;
}