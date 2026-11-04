#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "../src/headers.h"
#include "../src/conf.h"
#include "../src/file.h"
#include "../src/packmast.h"

#include <cstring>
#include <unistd.h>

// Harness: drive the packed-ELF32 unpack path (PackLinuxElf32::unpack) via the
// public upx_main() entry point. The raw fuzz bytes are written verbatim to a
// file (same mapping as the reference harness), then the same file is processed
// through several command modes that all reach Packer::unpack-style code:
//   -t        : test (Packer::doTest -> PackLinuxElf32::unpack with no output)
//   -d -o out : real decompression into an OutputFile (different fo state)
//   -l        : list (canUnpack / header parsing path)
// Running them serially on the same input also exercises serial re-use of
// upx_main() and any state left behind between runs.

static int run_upx(int argc, char **argv) {
    try {
        return upx_main(argc, argv);
    } catch (...) {
    }
    return -1;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char infilename[256];
    char outfilename[256];
    snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer.%d", (int) getpid());
    snprintf(outfilename, sizeof(outfilename), "/tmp/libfuzzer.%d.decompressed", (int) getpid());

    FILE *fp = fopen(infilename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    char argv_progname[4] = "upx";

    // 1) Anchor: test mode, exactly as the reference harness does.
    {
        char a_t[3] = "-t";
        char *argv_data[] = {argv_progname, a_t, infilename, nullptr};
        run_upx(3, argv_data);
    }

    // 2) Decompress into a real output file: PackLinuxElf32::unpack with fo != nullptr,
    //    which takes the write paths (un_shlib_1 / unpackExtent writing) as well.
    {
        unlink(outfilename);
        char a_d[3] = "-d";
        char a_f[3] = "-f";
        char a_q[3] = "-q";
        char a_o[3] = "-o";
        char *argv_data[] = {argv_progname, a_d, a_f, a_q, a_o, outfilename, infilename, nullptr};
        run_upx(7, argv_data);
        unlink(outfilename);
    }

    // 3) List mode: header / l_info / p_info parsing of the same packed file.
    {
        char a_l[3] = "-l";
        char *argv_data[] = {argv_progname, a_l, infilename, nullptr};
        run_upx(3, argv_data);
    }

    // 4) Re-entrant: test again after the other modes, to catch state carried
    //    across serial upx_main() invocations.
    {
        char a_t[3] = "-t";
        char a_q[3] = "-q";
        char *argv_data[] = {argv_progname, a_t, a_q, infilename, nullptr};
        run_upx(4, argv_data);
    }

    unlink(infilename);
    unlink(outfilename);
    return 0;
}