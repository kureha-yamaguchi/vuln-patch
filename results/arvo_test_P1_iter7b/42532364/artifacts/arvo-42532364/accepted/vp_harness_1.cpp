/* H2: PackLinuxElf32::canPack sibling probe.
 *
 * Root cause: UPX's ELF32 parsing trusts e_phnum and the Phdr array contents
 * from the untrusted file header, indexing Phdrs with only a loop-cap check
 * and reading get_te32/get_te16 fields at offsets computed from those counts.
 * The crash site (unpack) reaches get_le32/get_ne32 via that trust; canPack is
 * the parallel site on the COMPRESS path that iterates e_phnum Phdrs reading
 * get_te32(&phdr->p_type) before unpack is ever called.
 *
 * Strategy: keep the reference harness's bytes->file mapping intact so the
 * recorded PoC remains a valid seed, but drive the library down the *compress*
 * (canPack) route instead of the test/unpack route, and build an ELFCLASS32
 * LE EM_386 container in-harness so the fuzzer starts inside the right dialect.
 * We splice fuzz bytes into e_phnum / e_phoff / e_phentsize and the Phdr array
 * so libFuzzer owns the exact fields that drive the vulnerable indexing, and
 * we do NOT clamp them to safe values.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "../src/headers.h"
#include "../src/conf.h"
#include "../src/file.h"
#include "../src/packmast.h"

#include <unistd.h>

enum OpenMode { RO_MUST_EXIST, WO_MUST_EXIST_TRUNCATE, WO_MUST_CREATE, WO_CREATE_OR_TRUNCATE };

// Drive upx with a given command (-t test/unpack, default compress).
static void run_upx(const char *infilename, bool compress) {
    char argv_progname[4] = "upx";
    char argv_test_flag[3] = "-t";
    // force so a write-protected tmp is still processed on compress path;
    // -o /dev/null to avoid clobbering files when compressing.
    char argv_force[3] = "-f";
    char argv_ostdout[3] = "-o";
    char argv_devnull[10] = "/dev/null";

    char inbuf[256];
    snprintf(inbuf, sizeof(inbuf), "%s", infilename);

    if (compress) {
        char *argv_data[] = {argv_progname, argv_force, argv_ostdout,
                             argv_devnull, inbuf};
        try {
            upx_main(5, argv_data);
        } catch (...) {
        }
    } else {
        char *argv_data[] = {argv_progname, argv_test_flag, inbuf};
        try {
            upx_main(3, argv_data);
        } catch (...) {
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // do_one_file rejects files < 512 bytes; make sure we always have enough.
    if (size < 64)
        return 0;

    // Build an ELF32 LE EM_386 container in-harness. Start from the fuzz bytes
    // (so the recorded PoC maps through unchanged where it matters), then
    // stamp the fields that force canPack's Phdr-iteration branch, while
    // leaving e_phnum / e_phoff / e_phentsize / the Phdr array under fuzzer
    // control so they can push past MAX_ELF_HDR_32.

    // Minimum ELF32 Ehdr is 52 (0x34) bytes; we want room for a header area.
    size_t total = size < 2048 ? 2048 : size;
    unsigned char *buf = (unsigned char *) malloc(total);
    if (!buf)
        return 0;
    memset(buf, 0, total);
    memcpy(buf, data, size);

    // --- Fixed ELF32 identity so canPack / checkEhdr takes the ELF32 route ---
    buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 1;    // EI_CLASS = ELFCLASS32
    buf[5] = 1;    // EI_DATA  = ELFDATA2LSB (little endian)
    buf[6] = 1;    // EI_VERSION = EV_CURRENT
    // leave EI_OSABI / padding as-is (fuzzer owns some of it)

    // e_type (offset 0x10, 2 bytes LE) = ET_EXEC(2) or ET_DYN(3); keep fuzzed
    // value but bias toward 2 so the common exec canPack branch is taken when
    // the fuzzed byte would otherwise be junk. Still let bit toggles explore.
    // (We do not force it hard: only set if currently out of {2,3}.)
    {
        unsigned etype = buf[0x10] | (buf[0x11] << 8);
        if (etype != 2 && etype != 3) {
            buf[0x10] = 2; buf[0x11] = 0;
        }
    }

    // e_machine (offset 0x12, 2 bytes LE) = EM_386 (3)
    buf[0x12] = 3; buf[0x13] = 0;

    // e_version (offset 0x14, 4 bytes LE) = 1
    buf[0x14] = 1; buf[0x15] = 0; buf[0x16] = 0; buf[0x17] = 0;

    // e_ehsize (offset 0x28, 2 bytes LE) must equal sizeof(Elf32_Ehdr) = 52.
    buf[0x28] = 52; buf[0x29] = 0;

    // e_phoff (offset 0x1c, 4 bytes LE): canPack requires e_phoff == 52 for
    // contiguity; keep that so we reach the Phdr-iteration loop instead of
    // bailing early. (Phdr count/contents stay fuzzed.)
    buf[0x1c] = 52; buf[0x1d] = 0; buf[0x1e] = 0; buf[0x1f] = 0;

    // e_phentsize (offset 0x2a, 2 bytes LE): leave fuzzer control, but if 0 the
    // iteration degenerates; bias to sizeof(Elf32_Phdr)=32 only when zero.
    if (buf[0x2a] == 0 && buf[0x2b] == 0) {
        buf[0x2a] = 32; buf[0x2b] = 0;
    }

    // e_phnum (offset 0x2c, 2 bytes LE): FULLY fuzzer controlled. This is the
    // field that drives the trusted loop count in canPack. Deliberately NOT
    // clamped -- let it exceed MAX_ELF_HDR_32 / sizeof(Elf32_Phdr).

    // Write to a temp file (library consumes files, not buffers).
    char infilename[256];
    snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer.%d", (int) getpid());

    FILE *fp = fopen(infilename, "wb");
    if (!fp) {
        free(buf);
        return 0;
    }
    fwrite(buf, 1, total, fp);
    fclose(fp);
    free(buf);

    // Primary route (this harness's assigned sibling): the COMPRESS path, which
    // reaches PackLinuxElf32::canPack and its e_phnum-driven Phdr iteration.
    run_upx(infilename, /*compress=*/true);

    // Also keep the anchor route reachable so mutations that look like a packed
    // file still exercise the original unpack/get_le32 crash neighbourhood.
    run_upx(infilename, /*compress=*/false);

    unlink(infilename);
    return 0;
}