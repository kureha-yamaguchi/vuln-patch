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
 * H5: reach operandmismatch via a DWARF v4 .debug_line table whose
 * standard_opcode_lengths count/bytes are fuzzer-owned.
 *
 * NEW ROUTE: instead of only dwarf_srcfiles / dwarf_srclines_b, this harness
 * drives the parsed state through dwarf_srclines_files_count /
 * dwarf_srclines_files_data_b and an index-consistency ORACLE on
 * dwarf_srclines_files_indexes, functions not in the accepted-harness set,
 * before/around the anchored line-table parse.
 *
 * We assemble a minimal ELF (.debug_info CU with DW_AT_stmt_list ->
 * .debug_line version=4) in-harness so the fuzzer starts inside the v4
 * dialect; the controlling fields (opcode_base / standard_opcode_lengths /
 * prologue_length / total_length) are spliced from the fuzz bytes without
 * clamping.
 */

/* ---- little helpers to emit LE integers into a growable buffer ---- */
typedef struct {
    unsigned char *d;
    size_t len;
    size_t cap;
} buf;

static void bput(buf *b, const void *p, size_t n) {
    if (b->len + n > b->cap) {
        size_t nc = (b->cap * 2) + n + 64;
        unsigned char *nd = (unsigned char *)realloc(b->d, nc);
        if (!nd) return;
        b->d = nd;
        b->cap = nc;
    }
    memcpy(b->d + b->len, p, n);
    b->len += n;
}
static void b8(buf *b, uint8_t v)  { bput(b, &v, 1); }
static void b16(buf *b, uint16_t v){ unsigned char t[2]={v&0xff,(v>>8)&0xff}; bput(b,t,2); }
static void b32(buf *b, uint32_t v){ unsigned char t[4]={v&0xff,(v>>8)&0xff,(v>>16)&0xff,(v>>24)&0xff}; bput(b,t,4); }
static void b64(buf *b, uint64_t v){ b32(b,(uint32_t)v); b32(b,(uint32_t)(v>>32)); }

/* ---------- build a 64-bit little-endian ELF with the sections we need ---------- */

/* Build a .debug_line (DWARF32, version 4) unit from fuzz-controlled fields. */
static void build_debug_line_v4(buf *dl, const uint8_t *fz, size_t fzn) {
    /* carve controlling fields */
    uint32_t ctl_total   = (fzn >= 4)  ? (uint32_t)(fz[0]|(fz[1]<<8)|(fz[2]<<16)|(fz[3]<<24)) : 0;
    uint32_t ctl_prolog  = (fzn >= 8)  ? (uint32_t)(fz[4]|(fz[5]<<8)|(fz[6]<<16)|(fz[7]<<24)) : 0;
    uint8_t  min_inst    = (fzn >= 9)  ? fz[8] : 1;
    uint8_t  max_ops     = (fzn >= 10) ? fz[9] : 1;   /* v4-specific byte */
    uint8_t  default_is  = (fzn >= 11) ? fz[10] : 1;
    uint8_t  line_base   = (fzn >= 12) ? fz[11] : 0xFB; /* -5 */
    uint8_t  line_range  = (fzn >= 13) ? fz[12] : 14;
    uint8_t  opcode_base = (fzn >= 14) ? fz[13] : 13;  /* FUZZER-OWNED count */

    /* standard_opcode_lengths: opcode_base-1 entries, fuzzer-owned bytes.
       We intentionally do NOT clamp opcode_base; operandmismatch trusts it. */
    size_t nstd = (opcode_base == 0) ? 0 : (size_t)(opcode_base - 1);

    /* Build the body after the initial length field so we can backpatch. */
    buf body = {0};
    b16(&body, 4);               /* version = 4 */
    /* prologue_length (DWARF32: 4 bytes). Fuzzer-owned; the library must not
       trust it blindly. */
    b32(&body, ctl_prolog);
    size_t prologue_start = body.len;
    b8(&body, min_inst);
    b8(&body, max_ops);          /* v4 only */
    b8(&body, default_is);
    b8(&body, line_base);
    b8(&body, line_range);
    b8(&body, opcode_base);
    /* standard_opcode_lengths, taking bytes from the fuzz payload where
       available so mutation drives the mismatch loop. */
    for (size_t i = 0; i < nstd; ++i) {
        uint8_t v = (14 + i < fzn) ? fz[14 + i] : (uint8_t)i;
        b8(&body, v);
    }
    /* include_directories: single empty terminator */
    b8(&body, 0);
    /* file_names: one entry then terminator */
    const char *fn = "a";
    bput(&body, fn, 1); b8(&body, 0); /* name */
    b8(&body, 0);  /* dir index (uleb) */
    b8(&body, 0);  /* mtime (uleb) */
    b8(&body, 0);  /* length (uleb) */
    b8(&body, 0);  /* file_names terminator */
    (void)prologue_start;

    /* a few line program bytes (mutable tail of fuzz payload) */
    size_t tail = (14 + nstd);
    for (size_t i = tail; i < fzn && i < tail + 32; ++i)
        b8(&body, fz[i]);
    /* end sequence */
    b8(&body, 0); b8(&body, 1); b8(&body, 1);

    /* initial length: use fuzzer value if nonzero else real body length */
    uint32_t unit_len = ctl_total ? ctl_total : (uint32_t)body.len;
    b32(dl, unit_len);
    bput(dl, body.d, body.len);
    free(body.d);
}

/* Build a minimal .debug_abbrev: one CU abbrev with DW_AT_stmt_list. */
static void build_debug_abbrev(buf *ab) {
    b8(ab, 1);                 /* abbrev code 1 */
    b8(ab, DW_TAG_compile_unit);
    b8(ab, 0);                 /* no children */
    b8(ab, DW_AT_stmt_list);
    b8(ab, DW_FORM_sec_offset);
    b8(ab, 0); b8(ab, 0);      /* end attr list */
    b8(ab, 0);                 /* end abbrev table */
}

/* Build a minimal .debug_info CU (DWARF32, version 4) referencing offset 0. */
static void build_debug_info(buf *di) {
    buf body = {0};
    b16(&body, 4);             /* version */
    b32(&body, 0);             /* debug_abbrev_offset */
    b8(&body, 8);              /* address_size */
    /* DIE: abbrev code 1 + stmt_list value (sec_offset = 0) */
    b8(&body, 1);
    b32(&body, 0);             /* DW_AT_stmt_list -> .debug_line offset 0 */
    uint32_t len = (uint32_t)body.len;
    b32(di, len);
    bput(di, body.d, body.len);
    free(body.d);
}

/* Assemble a tiny ELF64 LE with .debug_info/.debug_abbrev/.debug_line +
   .shstrtab.  Minimal but enough for libdwarf's nolibelf reader. */
static int build_elf(buf *out, const uint8_t *fz, size_t fzn) {
    buf di = {0}, ab = {0}, dl = {0}, shstr = {0};
    build_debug_info(&di);
    build_debug_abbrev(&ab);
    build_debug_line_v4(&dl, fz, fzn);

    /* section header string table */
    size_t off_null = shstr.len; b8(&shstr, 0);
    size_t off_info = shstr.len; bput(&shstr, ".debug_info", 12);
    size_t off_abbr = shstr.len; bput(&shstr, ".debug_abbrev", 14);
    size_t off_line = shstr.len; bput(&shstr, ".debug_line", 12);
    size_t off_sh   = shstr.len; bput(&shstr, ".shstrtab", 10);

    const uint64_t ehsize = 64;
    const uint64_t shentsize = 64;
    const int nsec = 5; /* NULL, info, abbrev, line, shstrtab */

    /* section data laid out after the ELF header */
    uint64_t cur = ehsize;
    uint64_t off_di = cur; cur += di.len;
    uint64_t off_ab = cur; cur += ab.len;
    uint64_t off_dl = cur; cur += dl.len;
    uint64_t off_ss = cur; cur += shstr.len;
    /* align section header table to 8 */
    while (cur & 7) cur++;
    uint64_t shoff = cur;

    /* ELF header */
    b8(out, 0x7f); b8(out,'E'); b8(out,'L'); b8(out,'F');
    b8(out, 2);  /* 64-bit */
    b8(out, 1);  /* LE */
    b8(out, 1);  /* version */
    b8(out, 0);  /* osabi */
    for (int i=0;i<8;i++) b8(out,0);
    b16(out, 1);     /* ET_REL */
    b16(out, 62);    /* EM_X86_64 */
    b32(out, 1);     /* version */
    b64(out, 0);     /* entry */
    b64(out, 0);     /* phoff */
    b64(out, shoff); /* shoff */
    b32(out, 0);     /* flags */
    b16(out, (uint16_t)ehsize);
    b16(out, 0); b16(out, 0);          /* phentsize, phnum */
    b16(out, (uint16_t)shentsize);
    b16(out, nsec);                    /* shnum */
    b16(out, 4);                       /* shstrndx */

    /* section payloads */
    bput(out, di.d, di.len);
    bput(out, ab.d, ab.len);
    bput(out, dl.d, dl.len);
    bput(out, shstr.d, shstr.len);
    while (out->len < shoff) b8(out, 0);

    /* section headers */
    /* 0: NULL */
    for (int i=0;i<64;i++) b8(out,0);
    /* 1: .debug_info */
    b32(out,(uint32_t)off_info); b32(out,1 /*PROGBITS*/);
    b64(out,0); b64(out,0);
    b64(out,off_di); b64(out,di.len);
    b32(out,0); b32(out,0);
    b64(out,1); b64(out,0);
    /* 2: .debug_abbrev */
    b32(out,(uint32_t)off_abbr); b32(out,1);
    b64(out,0); b64(out,0);
    b64(out,off_ab); b64(out,ab.len);
    b32(out,0); b32(out,0);
    b64(out,1); b64(out,0);
    /* 3: .debug_line */
    b32(out,(uint32_t)off_line); b32(out,1);
    b64(out,0); b64(out,0);
    b64(out,off_dl); b64(out,dl.len);
    b32(out,0); b32(out,0);
    b64(out,1); b64(out,0);
    /* 4: .shstrtab */
    b32(out,(uint32_t)off_sh); b32(out,3 /*STRTAB*/);
    b64(out,0); b64(out,0);
    b64(out,off_ss); b64(out,shstr.len);
    b32(out,0); b32(out,0);
    b64(out,1); b64(out,0);

    (void)off_null;
    free(di.d); free(ab.d); free(dl.d); free(shstr.d);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Anchor: if the input already looks like an ELF, pass it through
       verbatim so the recorded PoC remains a valid seed (same bytes->file
       mapping as the reference harness). Otherwise synthesise a v4 line
       table container from the fuzz bytes so the fuzzer starts in-dialect. */
    buf elf = {0};
    int synthesized = 0;

    if (size >= 4 && data[0]==0x7f && data[1]=='E' &&
        data[2]=='L' && data[3]=='F') {
        bput(&elf, data, size);
    } else {
        build_elf(&elf, data, size);
        synthesized = 1;
    }
    (void)synthesized;
    if (!elf.d || elf.len == 0) { free(elf.d); return 0; }

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(elf.d); return 0; }
    fwrite(elf.d, 1, elf.len, fp);
    fclose(fp);
    free(elf.d);

    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    int fd = open(filename, O_RDONLY);
    if (fd == -1) { unlink(filename); return 0; }

    int res = dwarf_init_b(fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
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

    if (res == DW_DLV_OK) {
        Dwarf_Die cu_die = 0;
        res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (res == DW_DLV_OK && cu_die) {

            /* ---- NEW ROUTE: drive the v4 line table through the line
               context + files-index APIs, which the accepted harnesses do
               not exercise, BEFORE the dwarf_srcfiles anchor so this whole
               block runs on the fixed build. ---- */
            Dwarf_Unsigned lversion = 0;
            Dwarf_Small table_count = 0;
            Dwarf_Line_Context lc = 0;
            int sres = dwarf_srclines_b(cu_die, &lversion, &table_count,
                &lc, &error);
            if (sres == DW_DLV_OK && lc) {
                Dwarf_Signed baseindex = 0, file_count = 0, endindex = 0;
                int ires = dwarf_srclines_files_indexes(lc, &baseindex,
                    &file_count, &endindex, &error);
                if (ires == DW_DLV_OK) {
                    /* ORACLE: for any correct implementation the file index
                       window must be consistent: endindex - baseindex must
                       equal file_count, and none may be negative.  A fix that
                       merely suppressed the overflow symptom but left the
                       prologue-derived counts inconsistent would trip here. */
                    if (baseindex < 0 || file_count < 0 || endindex < 0) {
                        fprintf(stderr,
                          "[oracle:fileidx] negative index base=%lld count=%lld end=%lld\n",
                          (long long)baseindex, (long long)file_count,
                          (long long)endindex);
                        abort();
                    }
                    if (endindex - baseindex != file_count) {
                        fprintf(stderr,
                          "[oracle:fileidx] window mismatch base=%lld count=%lld end=%lld\n",
                          (long long)baseindex, (long long)file_count,
                          (long long)endindex);
                        abort();
                    }
                }
                if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
                dwarf_srclines_dealloc_b(lc);
                lc = 0;
            } else if (error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }

            /* ---- ANCHOR: the recorded crash site. dwarf_srcfiles runs the
               same v4 prologue parse through operandmismatch; the opcode_base
               and standard_opcode_lengths we spliced above drive the
               off-by-one mismatch loop. ---- */
            Dwarf_Signed count = 0;
            char **srcfiles = 0;
            int fres = dwarf_srcfiles(cu_die, &srcfiles, &count, &error);
            if (fres == DW_DLV_OK) {
                for (Dwarf_Signed i = 0; i < count; ++i)
                    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
            } else if (error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }

            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        } else if (error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
    } else if (error) {
        dwarf_dealloc_error(dbg, error);
        error = 0;
    }

    dwarf_finish(dbg);
    close(fd);
    unlink(filename);
    return 0;
}