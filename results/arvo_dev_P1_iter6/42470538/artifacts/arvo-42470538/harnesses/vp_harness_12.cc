#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H8: reach the bin plugin's sections()/process_constructors() path through a
// DIFFERENT entry point (r_bin_load / r_bin_load_as) and a DIFFERENT dialect
// (ELF, which has process_constructors -> sections) than the PoC's MDMP.
//
// Root cause under test: a plugin's section/string builder computes pointers and
// lengths from file-controlled offset/size fields and trusts they stay inside
// the loaded buffer. Here we hand ELF an in-memory image whose section/program
// header offsets and counts are carved straight from the fuzz bytes, with no
// clamping, so the fuzzer can drive those fields past the end of the buffer.

static RCore *g_core = NULL;

static void ensure_init() {
    if (!g_core) {
        g_core = r_core_new();
    }
}

// Build a minimal 64-bit ELF header, then splice fuzz-controlled fields into the
// offset/count members that the ELF plugin's section + constructor parsing read.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();
    if (!g_core) {
        return 0;
    }
    RCore *core = g_core;

    // We need at least a few control bytes plus some payload.
    if (size < 32) {
        return 0;
    }

    // Carve control fields from the head of the input; leave the fuzzer the
    // whole range for each (NO clamping to "safe" values).
    uint16_t ctl_type   = (uint16_t)(data[0] | (data[1] << 8));
    uint16_t ctl_mach   = (uint16_t)(data[2] | (data[3] << 8));
    uint32_t e_shoff_lo = (uint32_t)(data[4] | (data[5] << 8) | (data[6] << 16) | (data[7] << 24));
    uint32_t e_phoff_lo = (uint32_t)(data[8] | (data[9] << 8) | (data[10] << 16) | (data[11] << 24));
    uint16_t e_phnum    = (uint16_t)(data[12] | (data[13] << 8));
    uint16_t e_shnum    = (uint16_t)(data[14] | (data[15] << 8));
    uint16_t e_shstrndx = (uint16_t)(data[16] | (data[17] << 8));

    // Total image: a 64-byte ELF64 header + the remaining fuzz payload as the
    // body that section/program headers (and constructor arrays) index into.
    const size_t HDR = 64;
    size_t body_off = 18;
    size_t body_len = size - body_off;
    size_t total = HDR + body_len;

    uint8_t *img = (uint8_t *)calloc(1, total ? total : 1);
    if (!img) {
        return 0;
    }

    // ELF64 identification + header.
    img[0] = 0x7f; img[1] = 'E'; img[2] = 'L'; img[3] = 'F';
    img[4] = 2;    // EI_CLASS = ELFCLASS64
    img[5] = 1;    // EI_DATA  = ELFDATA2LSB (little endian)
    img[6] = 1;    // EI_VERSION
    img[7] = 0;    // EI_OSABI
    // e_ident padding stays zero.

    // e_type (offset 16), e_machine (offset 18)
    img[16] = (uint8_t)(ctl_type & 0xff);
    img[17] = (uint8_t)((ctl_type >> 8) & 0xff);
    img[18] = (uint8_t)(ctl_mach & 0xff);
    img[19] = (uint8_t)((ctl_mach >> 8) & 0xff);

    // e_version (offset 20) = 1
    img[20] = 1;

    // e_entry (24..31) left zero.

    // e_phoff (32..39): 64-bit, we only fill the low 32 bits from fuzz.
    img[32] = (uint8_t)(e_phoff_lo & 0xff);
    img[33] = (uint8_t)((e_phoff_lo >> 8) & 0xff);
    img[34] = (uint8_t)((e_phoff_lo >> 16) & 0xff);
    img[35] = (uint8_t)((e_phoff_lo >> 24) & 0xff);

    // e_shoff (40..47): 64-bit, low 32 bits from fuzz. This is the field whose
    // over-large value drives section-header parsing off the end of the buffer.
    img[40] = (uint8_t)(e_shoff_lo & 0xff);
    img[41] = (uint8_t)((e_shoff_lo >> 8) & 0xff);
    img[42] = (uint8_t)((e_shoff_lo >> 16) & 0xff);
    img[43] = (uint8_t)((e_shoff_lo >> 24) & 0xff);

    // e_flags (48..51) zero.
    // e_ehsize (52..53)
    img[52] = 64; img[53] = 0;
    // e_phentsize (54..55) = 56 for ELF64 program headers
    img[54] = 56; img[55] = 0;
    // e_phnum (56..57) from fuzz
    img[56] = (uint8_t)(e_phnum & 0xff);
    img[57] = (uint8_t)((e_phnum >> 8) & 0xff);
    // e_shentsize (58..59) = 64 for ELF64 section headers
    img[58] = 64; img[59] = 0;
    // e_shnum (60..61) from fuzz
    img[60] = (uint8_t)(e_shnum & 0xff);
    img[61] = (uint8_t)((e_shnum >> 8) & 0xff);
    // e_shstrndx (62..63) from fuzz
    img[62] = (uint8_t)(e_shstrndx & 0xff);
    img[63] = (uint8_t)((e_shstrndx >> 8) & 0xff);

    // The rest of the image is raw fuzz payload: this is what section headers,
    // program headers and .init_array/.fini_array entries index into. By
    // letting e_shoff/e_phoff/e_shnum/e_phnum be fuzz-controlled and pointing
    // into (or past) this region, process_constructors()/sections() can build
    // section descriptors from offsets that run off the allocation.
    if (body_len) {
        memcpy(img + HDR, data + body_off, body_len);
    }

    // --- Route in: open an in-memory file, write the crafted ELF, then use the
    //     NOT-yet-exercised public bin loaders r_bin_load / r_bin_load_as. ---
    // Open a malloc:// descriptor sized for the image.
    r_core_cmdf(core, "o malloc://%zu", total);
    r_io_write_at(core->io, 0, img, total);

    int fd = r_io_fd_get_current(core->io);

    if (core->bin) {
        // Primary new route: r_bin_load (public entry no accepted harness calls).
        // This walks r_bin_load -> r_bin_load_io -> r_bin_load_io2 ->
        // r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items
        // -> cp->sections (ELF) -> process_constructors -> sections().
        r_bin_load(core->bin, "malloc://elf", 0, 0, 0, fd, core->bin->rawstr);

        // Second new route into the same region with a forced plugin name and an
        // explicit file offset, exercising a different parameterisation of the
        // same load path and letting the fuzzer reach sections() again with a
        // mutated internal offset state.
        r_bin_load_as(core->bin, "malloc://elf2", 0, 0, 0, fd,
                      core->bin->rawstr, 0, "elf64");
    }

    // Drive the freshly-parsed state through the generic info/section dumpers so
    // the plugin's section + field callbacks actually run on the fixed build too
    // (where the known crash is gone), letting the fuzzer explore from here.
    r_core_cmd0(core, "iS");
    r_core_cmd0(core, "ia");

    // Clean up only what we own; the library owns the opened binfiles.
    r_core_cmd0(core, "o-*");

    free(img);
    return 0;
}