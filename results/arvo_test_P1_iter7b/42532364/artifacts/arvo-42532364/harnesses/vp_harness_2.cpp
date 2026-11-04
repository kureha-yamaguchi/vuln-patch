#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "../src/headers.h"
#include "../src/conf.h"
#include "../src/file.h"
#include "../src/packmast.h"

#include <cstdlib>
#include <cstring>
#include <unistd.h>

// Build a 32-bit ET_DYN ELF skeleton container in-memory, splicing fuzz bytes
// into the fields that drive PackLinuxElf32::unpack's shlib branch, then feed
// it to upx via the real public API (upx_main) under several command modes
// that the existing harness does not drive (-d decompress / -l list), so that
// the un_shlib_1 / get_le32 geometry at p_lx_elf.cpp:8573 is exercised along a
// path the ET_EXEC '-t' fix may not have hardened.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need enough raw material to shape the container and keep the file large
    // enough to pass do_one_file's size>=512 gate.
    if (size < 64)
        return 0;

    // Compose a working buffer: a 32-bit ELF header + two program headers
    // forced to the ET_DYN / PT_DYNAMIC shape, with the remaining bytes taken
    // directly from the fuzz input so that l_info/UPX magic, p_info/b_info and
    // the Phdr fields are all mutator-controlled.
    size_t total = size;
    if (total < 1024)
        total = 1024; // pad up past the 512-byte minimum with controlled bytes
    unsigned char *buf = (unsigned char *) malloc(total);
    if (!buf)
        return 0;

    // Start from the fuzz bytes (repeated to fill), so overlay/tail geometry is
    // entirely data-driven.
    for (size_t i = 0; i < total; i++)
        buf[i] = data[i % size];

    // ---- ELF32 Ehdr (little-endian, EM_386) ----
    // e_ident
    buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 1;    // ELFCLASS32
    buf[5] = 1;    // ELFDATA2LSB
    buf[6] = 1;    // EV_CURRENT
    buf[7] = 0;    // ELFOSABI_NONE (EI_OSABI)
    for (int i = 8; i < 16; i++) buf[i] = 0;

    // e_type = ET_DYN (3) -> selects the shlib branch
    buf[16] = 3; buf[17] = 0;
    // e_machine = EM_386 (3)
    buf[18] = 3; buf[19] = 0;
    // e_version = 1
    buf[20] = 1; buf[21] = 0; buf[22] = 0; buf[23] = 0;
    // e_entry : carved from fuzz bytes (don't clamp)
    buf[24] = data[0]; buf[25] = data[1]; buf[26] = data[2]; buf[27] = data[3];
    // e_phoff = sizeof(Elf32_Ehdr) = 52 (unpack requires e_phoff==52)
    buf[28] = 52; buf[29] = 0; buf[30] = 0; buf[31] = 0;
    // e_shoff : carved
    buf[32] = data[4]; buf[33] = data[5]; buf[34] = data[6]; buf[35] = data[7];
    // e_flags : carved
    buf[36] = data[8]; buf[37] = data[9]; buf[38] = data[10]; buf[39] = data[11];
    // e_ehsize = 52
    buf[40] = 52; buf[41] = 0;
    // e_phentsize = 32
    buf[42] = 32; buf[43] = 0;
    // e_phnum : carved from fuzz bytes -- THIS is a key controlling field
    // (c_phnum / u_phnum). Give the fuzzer the full 16-bit range.
    buf[44] = data[12]; buf[45] = data[13];
    // e_shentsize = 40
    buf[46] = 40; buf[47] = 0;
    // e_shnum : carved
    buf[48] = data[14]; buf[49] = data[15];
    // e_shstrndx : carved
    buf[50] = data[16]; buf[51] = data[17];

    // ---- Phdr[0] @ offset 52 : PT_DYNAMIC (2) so dynhdr != null ----
    {
        unsigned char *p = buf + 52;
        // p_type = PT_DYNAMIC (2)
        p[0] = 2; p[1] = 0; p[2] = 0; p[3] = 0;
        // p_offset : carved (drives Phdr-indexed get_le32 reads)
        p[4]  = data[18 % size]; p[5]  = data[19 % size];
        p[6]  = data[20 % size]; p[7]  = data[21 % size];
        // p_vaddr : carved
        p[8]  = data[22 % size]; p[9]  = data[23 % size];
        p[10] = data[24 % size]; p[11] = data[25 % size];
        // p_paddr : carved
        p[12] = data[26 % size]; p[13] = data[27 % size];
        p[14] = data[28 % size]; p[15] = data[29 % size];
        // p_filesz : carved
        p[16] = data[30 % size]; p[17] = data[31 % size];
        p[18] = data[32 % size]; p[19] = data[33 % size];
        // p_memsz : carved
        p[20] = data[34 % size]; p[21] = data[35 % size];
        p[22] = data[36 % size]; p[23] = data[37 % size];
        // p_flags : carved
        p[24] = data[38 % size]; p[25] = data[39 % size];
        p[26] = data[40 % size]; p[27] = data[41 % size];
        // p_align : carved
        p[28] = data[42 % size]; p[29] = data[43 % size];
        p[30] = data[44 % size]; p[31] = data[45 % size];
    }

    // ---- Phdr[1] @ offset 84 : PT_LOAD (1), rest carved ----
    {
        unsigned char *p = buf + 84;
        // p_type = PT_LOAD (1)
        p[0] = 1; p[1] = 0; p[2] = 0; p[3] = 0;
        for (int i = 4; i < 32; i++)
            p[i] = data[(46 + i) % size];
    }

    // Everything from offset 116 onward is already fuzz-derived (via the fill
    // loop), carrying the UPX l_info magic, p_info and b_info that unpack reads
    // from the overlay. We deliberately do NOT fix those up: the fuzzer owns
    // them, so sz_elf_hdrs / overlay_offset / ph.u_len geometry is explored.

    // Write to a temp file (the public API wants a path).
    char infilename[256];
    snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer_h3.%d", (int) getpid());
    char outfilename[256];
    snprintf(outfilename, sizeof(outfilename), "/tmp/libfuzzer_h3.%d.out", (int) getpid());

    FILE *fp = fopen(infilename, "wb");
    if (!fp) {
        free(buf);
        return 0;
    }
    fwrite(buf, 1, total, fp);
    fclose(fp);
    free(buf);

    char argv_progname[4] = "upx";

    // Route 1: LIST mode (-l) -> PackMaster::list(), a public entry into the
    // same unpack/header-parsing region that the reference harness (-t) does
    // not exercise. This parses the container headers before any decompress.
    {
        char opt_list[3] = "-l";
        char *argv_data[] = {argv_progname, opt_list, infilename};
        try {
            upx_main(3, argv_data);
        } catch (...) {
        }
    }

    // Route 2: DECOMPRESS mode (-d) to stdout-less temp output ->
    // PackMaster::unpack() -> PackLinuxElf32::unpack along the shlib branch.
    // This is a distinct command path (CMD_DECOMPRESS) from the anchored
    // CMD_TEST, driving the same geometry through a different caller.
    {
        char opt_d[3]  = "-d";
        char opt_o[3]  = "-o";
        char opt_f[3]  = "-f";
        char *argv_data[] = {argv_progname, opt_d, opt_f, opt_o, outfilename, infilename};
        try {
            upx_main(6, argv_data);
        } catch (...) {
        }
    }

    // Route 3: the anchored TEST mode (-t), matching the recorded PoC's
    // bytes-to-API mapping so the seed still reproduces, but reached only after
    // the new list/decompress routes above have driven the same input.
    {
        char opt_t[3] = "-t";
        char *argv_data[] = {argv_progname, opt_t, infilename};
        try {
            upx_main(3, argv_data);
        } catch (...) {
        }
    }

    unlink(infilename);
    unlink(outfilename);
    return 0;
}