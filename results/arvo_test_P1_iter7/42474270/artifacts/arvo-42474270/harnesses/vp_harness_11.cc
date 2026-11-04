#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// Build a minimal ELF32 LSB executable containing a .symtab + .strtab where
// the symbol string begins with a Swift-mangled prefix ("_T..."), so that
// symbol demangling during r_bin_object_set_items reaches
// r_bin_demangle_swift (libr/bin/mangling/swift-sd.c). The mangled string
// body is owned by the fuzzer, so STRCAT_BOUNDS off-by-one / out[1024]
// overflows can be probed.

static void w16(uint8_t *p, uint16_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void w32(uint8_t *p, uint32_t v) {
    p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static RCore *core = NULL;
    if (!core) {
        core = r_core_new();
        if (!core) return 0;
    }

    // The fuzzer-owned payload becomes the Swift-mangled symbol name body.
    // Keep it bounded so a single run is fast.
    size_t body_len = size;
    if (body_len > 4096) body_len = 4096;

    // Build the string table:
    //   index 0: NUL
    //   index 1: "_T" + fuzzer body + NUL   (Swift prefix forces demangler)
    // We let the fuzzer choose whether to put NUL terminators inside the body.
    // strtab layout: [0]\0 [1.."_T"...]\0
    size_t strtab_sz = 1 /*leading NUL*/ + 2 /*"_T"*/ + body_len + 1 /*NUL*/;
    uint8_t *strtab = (uint8_t *)malloc(strtab_sz);
    if (!strtab) return 0;
    strtab[0] = 0;
    strtab[1] = '_';
    strtab[2] = 'T';
    if (body_len) memcpy(strtab + 3, data, body_len);
    strtab[strtab_sz - 1] = 0;
    uint32_t sym_name_off = 1; // points at "_T..."

    // ELF layout (all little-endian, ELFCLASS32):
    //  [0x00]              ELF header (52 bytes)
    //  [ehsize]            .strtab data
    //  [... aligned]       .symtab data (2 Elf32_Sym entries: null + our sym)
    //  [... ]              section header string table (.shstrtab)
    //  [... ]              section header table (5 entries)
    const uint32_t ehsize = 52;

    // section name string table contents
    const char shstr[] = "\0.symtab\0.strtab\0.shstrtab\0";
    const uint32_t name_symtab   = 1;   // offset of ".symtab"
    const uint32_t name_strtab   = 9;   // offset of ".strtab"
    const uint32_t name_shstrtab = 17;  // offset of ".shstrtab"
    const uint32_t shstr_sz = sizeof(shstr) - 1 + 1; // include final content

    // Elf32_Sym is 16 bytes. Two syms: null + ours.
    const uint32_t symentsize = 16;
    const uint32_t nsyms = 2;
    const uint32_t symtab_sz = symentsize * nsyms;

    // Compute offsets (4-byte aligned where it matters).
    auto align4 = [](uint32_t x){ return (x + 3u) & ~3u; };

    uint32_t off_strtab   = ehsize;
    uint32_t off_symtab   = align4(off_strtab + (uint32_t)strtab_sz);
    uint32_t off_shstrtab = off_symtab + symtab_sz;
    uint32_t off_shtab    = align4(off_shstrtab + shstr_sz);

    const uint32_t shentsize = 40; // Elf32_Shdr
    const uint32_t nshdr = 5;      // null, .symtab, .strtab, .shstrtab + spare
    uint32_t total = off_shtab + shentsize * nshdr;

    uint8_t *elf = (uint8_t *)calloc(1, total);
    if (!elf) { free(strtab); return 0; }

    // ---- ELF header ----
    elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 1; // ELFCLASS32
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    // e_ident padding already zero
    w16(elf + 16, 2);        // e_type = ET_EXEC
    w16(elf + 18, 3);        // e_machine = EM_386
    w32(elf + 20, 1);        // e_version
    w32(elf + 24, 0);        // e_entry
    w32(elf + 28, 0);        // e_phoff
    w32(elf + 32, off_shtab);// e_shoff
    w32(elf + 36, 0);        // e_flags
    w16(elf + 40, ehsize);   // e_ehsize
    w16(elf + 42, 0);        // e_phentsize
    w16(elf + 44, 0);        // e_phnum
    w16(elf + 46, shentsize);// e_shentsize
    w16(elf + 48, nshdr);    // e_shnum
    w16(elf + 50, 3);        // e_shstrndx -> section 3 (.shstrtab)

    // ---- string table ----
    memcpy(elf + off_strtab, strtab, strtab_sz);

    // ---- symbol table ----
    // sym[0] = null (all zero, already)
    uint8_t *sym1 = elf + off_symtab + symentsize;
    w32(sym1 + 0, sym_name_off);   // st_name -> "_T..."
    w32(sym1 + 4, 0x08048000);     // st_value
    w32(sym1 + 8, 0);              // st_size
    sym1[12] = (1 << 4) | 2;       // st_info: STB_GLOBAL, STT_FUNC
    sym1[13] = 0;                  // st_other
    w16(sym1 + 14, 1);             // st_shndx (non-zero -> defined)

    // ---- section header string table ----
    memcpy(elf + off_shstrtab, shstr, sizeof(shstr) - 1);

    // ---- section headers ----
    uint8_t *sh = elf + off_shtab;
    // sh[0] = null section (all zero)
    // sh[1] = .symtab  (SHT_SYMTAB=2)
    {
        uint8_t *s = sh + shentsize * 1;
        w32(s + 0,  name_symtab);
        w32(s + 4,  2);             // SHT_SYMTAB
        w32(s + 8,  0);             // flags
        w32(s + 12, 0);             // addr
        w32(s + 16, off_symtab);    // offset
        w32(s + 20, symtab_sz);     // size
        w32(s + 24, 2);             // link -> .strtab section index
        w32(s + 28, 1);             // info -> first global index
        w32(s + 32, 4);             // addralign
        w32(s + 36, symentsize);    // entsize
    }
    // sh[2] = .strtab (SHT_STRTAB=3)
    {
        uint8_t *s = sh + shentsize * 2;
        w32(s + 0,  name_strtab);
        w32(s + 4,  3);             // SHT_STRTAB
        w32(s + 8,  0);
        w32(s + 12, 0);
        w32(s + 16, off_strtab);
        w32(s + 20, (uint32_t)strtab_sz);
        w32(s + 24, 0);
        w32(s + 28, 0);
        w32(s + 32, 1);
        w32(s + 36, 0);
    }
    // sh[3] = .shstrtab (SHT_STRTAB=3)
    {
        uint8_t *s = sh + shentsize * 3;
        w32(s + 0,  name_shstrtab);
        w32(s + 4,  3);
        w32(s + 8,  0);
        w32(s + 12, 0);
        w32(s + 16, off_shstrtab);
        w32(s + 20, shstr_sz);
        w32(s + 24, 0);
        w32(s + 28, 0);
        w32(s + 32, 1);
        w32(s + 36, 0);
    }
    // sh[4] = spare/null (zero)

    // Feed the crafted ELF into a malloc:// backend and load it as a binary,
    // driving symbol demangling via a route (r_core_bin_load) distinct from
    // the accepted harnesses' "oba 0"/"ia" path.
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "o malloc://%u", (unsigned)total);
    r_core_cmd0(core, cmd);
    r_io_write_at(core->io, 0, elf, total);

    // Public entry that loads the binary and runs the plugin's info()/symbol
    // processing, reaching the swift demangler for our "_T" symbol.
    r_core_bin_load(core, NULL, 0);

    // Also exercise symbol listing / language detection paths that invoke
    // r_bin_filter_symbols and classes_from_symbols demanglers.
    r_core_cmd0(core, "is");
    r_core_cmd0(core, "isq");

    // Clean up the opened file so state does not accumulate across runs.
    r_core_cmd0(core, "o-*");

    free(elf);
    free(strtab);
    return 0;
}