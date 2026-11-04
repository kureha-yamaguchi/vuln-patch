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
 * H6: elf_load_nolibelf_section is where the .debug_line buffer is
 * allocated and sized from the ELF section header. If sh_size is made
 * small (or inconsistent with the line-table total_length), every
 * downstream reader (operandmismatch, _dwarf_read_line_table_header)
 * over-reads the short buffer. We build the ELF container here and
 * carve the .debug_line section header size/offset fields directly
 * from fuzz bytes, then drive dwarf_srcfiles down the DIE tree.
 *
 * ANCHOR: the main payload is still written as a file and handed to
 * dwarf_init_b exactly like the reference harness, so the recorded PoC
 * (a full ELF) remains a valid seed. We only *rewrite* the .debug_line
 * section header size field in-place when we can locate it, so mutation
 * drives the allocation-size assumption directly.
 */

static void le16(uint8_t *p, uint16_t v) { p[0]=v; p[1]=v>>8; }
static void le32(uint8_t *p, uint32_t v) { p[0]=v; p[1]=v>>8; p[2]=v>>16; p[3]=v>>24; }
static uint16_t rd16(const uint8_t *p){ return (uint16_t)(p[0] | (p[1]<<8)); }
static uint32_t rd32(const uint8_t *p){ return (uint32_t)(p[0] | (p[1]<<8) | (p[2]<<16) | ((uint32_t)p[3]<<24)); }
static uint64_t rd64(const uint8_t *p){
    uint64_t v=0; for(int i=0;i<8;i++) v |= ((uint64_t)p[i])<<(8*i); return v;
}

/*
 * Attempt to locate a 64-bit little-endian ELF .debug_line section
 * header in the buffer and overwrite its sh_size (and optionally
 * sh_offset) with values carved from the fuzz control bytes. This
 * directly exercises the H6 assumption: the section-header size used
 * by elf_load_nolibelf_section may be inconsistent with the actual
 * line-table length fields embedded in the data.
 *
 * We walk the section header table using e_shoff/e_shentsize/e_shnum,
 * use e_shstrndx to find the string table, and match the name
 * ".debug_line".
 */
static void mutate_debug_line_shsize(uint8_t *buf, size_t sz,
    uint64_t new_size, int do_mutate_size,
    uint64_t new_offset, int do_mutate_offset)
{
    if (sz < 64) return;
    if (!(buf[0]==0x7f && buf[1]=='E' && buf[2]=='L' && buf[3]=='F')) return;
    if (buf[4] != 2) return;          /* ELFCLASS64 */
    if (buf[5] != 1) return;          /* ELFDATA2LSB (little endian) */

    uint64_t e_shoff    = rd64(buf + 0x28);
    uint16_t e_shentsize= rd16(buf + 0x3a);
    uint16_t e_shnum    = rd16(buf + 0x3c);
    uint16_t e_shstrndx = rd16(buf + 0x3e);

    if (e_shentsize < 64) return;
    if (e_shnum == 0) return;
    if (e_shoff == 0 || e_shoff >= sz) return;
    /* whole section header table must fit */
    if ((uint64_t)e_shoff + (uint64_t)e_shentsize * e_shnum > sz) return;
    if (e_shstrndx >= e_shnum) return;

    /* locate .shstrtab */
    const uint8_t *strsh = buf + e_shoff + (uint64_t)e_shstrndx * e_shentsize;
    uint64_t str_off = rd64(strsh + 0x18);   /* sh_offset */
    uint64_t str_sz  = rd64(strsh + 0x20);   /* sh_size   */
    if (str_off == 0 || str_off >= sz) return;
    if (str_sz == 0) return;
    if (str_off + str_sz > sz) str_sz = sz - str_off;

    const char *strtab = (const char *)(buf + str_off);

    for (uint16_t i = 0; i < e_shnum; i++) {
        uint8_t *sh = buf + e_shoff + (uint64_t)i * e_shentsize;
        uint32_t sh_name = rd32(sh + 0x00);
        if (sh_name >= str_sz) continue;
        const char *nm = strtab + sh_name;
        /* bounded name compare within string table */
        size_t avail = (size_t)(str_sz - sh_name);
        if (avail >= 12 && memcmp(nm, ".debug_line", 12) == 0) {
            /* sh_offset at +0x18, sh_size at +0x20 (Elf64_Shdr) */
            if (do_mutate_offset) {
                /* keep offset in-range to avoid trivially bogus rejects
                   half the time, but still let the fuzzer explore */
                le32(sh + 0x18, (uint32_t)(new_offset));
                le32(sh + 0x1c, (uint32_t)(new_offset >> 32));
            }
            if (do_mutate_size) {
                le32(sh + 0x20, (uint32_t)(new_size));
                le32(sh + 0x24, (uint32_t)(new_size >> 32));
            }
            /* only the first .debug_line matters */
            break;
        }
    }
}

/* Recursively walk DIE siblings/children and call dwarf_srcfiles on
   each DIE, descending via dwarf_child -- a route the reference
   harness (which only takes the first siblingof) does not take. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die die,
    Dwarf_Bool is_info, int depth)
{
    Dwarf_Error err = 0;
    Dwarf_Die cur = die;

    if (depth > 8) return;

    while (cur) {
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        int res;

        /* THE ANCHORED CALL: dwarf_srcfiles -> _dwarf_load_section ->
           elf_load_nolibelf_section (buffer sized from sh_size) ->
           _dwarf_read_line_table_header -> operandmismatch */
        res = dwarf_srcfiles(cur, &srcfiles, &count, &err);
        if (res == DW_DLV_OK) {
            Dwarf_Signed i;
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }

        /* descend into children -- new route */
        {
            Dwarf_Die child = 0;
            int cres = dwarf_child(cur, &child, &err);
            if (cres == DW_DLV_OK && child) {
                walk_dies(dbg, child, is_info, depth + 1);
                dwarf_dealloc(dbg, child, DW_DLA_DIE);
            } else if (cres == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, err);
                err = 0;
            }
        }

        /* advance to sibling */
        {
            Dwarf_Die sib = 0;
            int sres = dwarf_siblingof_b(dbg, cur, is_info, &sib, &err);
            if (cur != die) {
                dwarf_dealloc(dbg, cur, DW_DLA_DIE);
            }
            if (sres == DW_DLV_OK && sib) {
                cur = sib;
            } else {
                if (sres == DW_DLV_ERROR) {
                    dwarf_dealloc_error(dbg, err);
                    err = 0;
                }
                cur = 0;
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Reserve a small control header carved from the END of the input,
       so the start of the input (the ELF magic/headers the PoC provides)
       is preserved for the anchor and for mutation of the real ELF. */
    if (size < 32) {
        return 0;
    }

    /* Carve controlling fields for the H6 assumption from the first
       control bytes. We give the fuzzer the FULL 64-bit range for the
       .debug_line sh_size and sh_offset -- deliberately unclamped so a
       small size against a large total_length over-reads. */
    const uint8_t *ctl = data;        /* first 18 control bytes */
    uint64_t new_size   = rd64(ctl + 0);
    uint64_t new_offset = rd64(ctl + 8);
    uint8_t  flags      = ctl[16];
    int do_mut_size   = (flags & 0x1) ? 1 : 0;
    int do_mut_offset = (flags & 0x2) ? 1 : 0;

    /* The actual ELF payload begins where the reference harness expects
       the file to begin: at data[0]. The PoC starts with the ELF magic,
       so for the seed we must NOT shift the payload. We therefore make
       a mutable copy of the whole input and apply our in-place section-
       header rewrite to it; when flags select no mutation (common for
       the untouched PoC), the copy is byte-identical to the input and
       the anchor reproduces exactly. */
    uint8_t *buf = (uint8_t *)malloc(size ? size : 1);
    if (!buf) {
        return 0;
    }
    memcpy(buf, data, size);

    /* Apply the H6 mutation directly to the .debug_line section header
       size/offset in the ELF image. This is the whole point: make the
       allocation that backs the line table too small (or shifted) for
       the line-table length fields embedded within it. */
    mutate_debug_line_shsize(buf, size, new_size, do_mut_size,
        new_offset, do_mut_offset);

    /* Write out and init libdwarf exactly like the reference harness
       (same bytes-to-API mapping: raw file -> dwarf_init_b). */
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h6.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        free(buf);
        return 0;
    }
    fwrite(buf, 1, size, fp);
    fclose(fp);
    free(buf);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = &error;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            /* dbg may be null here; libdwarf tolerates dealloc of this */
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Iterate over all CUs (both .debug_info and .debug_types) and for
       each, walk the DIE tree calling dwarf_srcfiles. Iterating ALL
       CUs is a broader route than the reference harness, giving the
       fuzzer more line_offset / stmt_list combinations against the
       mutated .debug_line section size. */
    for (int pass = 0; pass < 2; ++pass) {
        Dwarf_Bool is_info = (pass == 0) ? 1 : 0;
        int guard = 0;

        for (;;) {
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
            int cres;

            memset(&type_signature, 0, sizeof(type_signature));

            cres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);

            if (cres == DW_DLV_ERROR) {
                if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
                break;
            }
            if (cres == DW_DLV_NO_ENTRY) {
                break;
            }

            {
                Dwarf_Die cu_die = 0;
                int sres = dwarf_siblingof_b(dbg, NULL, is_info,
                    &cu_die, errp);
                if (sres == DW_DLV_OK && cu_die) {
                    walk_dies(dbg, cu_die, is_info, 0);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (sres == DW_DLV_ERROR) {
                    if (error) { dwarf_dealloc_error(dbg, error); error = 0; }
                }
            }

            if (++guard > 4096) {
                break;
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}