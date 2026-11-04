#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "../src/headers.h"
#include "../src/conf.h"
#include "../src/file.h"
#include "../src/packmast.h"

// Route: drive the same packed-file bytes through the DECOMPRESS command
// (upx -d -o <out>), which reaches PackLinuxElf32::unpack via
// PackMaster::unpack -> Packer::doUnpack instead of the test path.
// It then runs the FILEINFO command, and only after that the original
// test (-t) path.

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
    snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer.%d", getpid());
    snprintf(outfilename, sizeof(outfilename), "/tmp/libfuzzer.%d.decompressed", getpid());

    FILE *fp = fopen(infilename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    // 1) Decompress to an explicit output file:
    //    PackMaster::unpack -> Packer::doUnpack -> PackLinuxElf32::unpack(fo)
    //    with a real OutputFile (not the null sink used by -t).
    {
        unlink(outfilename);
        char a0[] = "upx";
        char a1[] = "-d";
        char a2[] = "-q";
        char a3[] = "-o";
        char *argv_d[] = {a0, a1, a2, a3, outfilename, infilename};
        run_upx(6, argv_d);
        unlink(outfilename);
    }

    // 2) File-info mode: PackMaster::fileInfo over the same bytes.
    {
        char a0[] = "upx";
        char a1[] = "--fileinfo";
        char a2[] = "-q";
        char *argv_fi[] = {a0, a1, a2, infilename};
        run_upx(4, argv_fi);
    }

    // 3) Decompress again with forced overwrite into the same output path
    //    (re-entrant use of upx_main / unpack with a pre-existing output).
    {
        FILE *op = fopen(outfilename, "wb");
        if (op)
            fclose(op);
        char a0[] = "upx";
        char a1[] = "-d";
        char a2[] = "-qq";
        char a3[] = "-ff";
        char a4[] = "-o";
        char *argv_d2[] = {a0, a1, a2, a3, a4, outfilename, infilename};
        run_upx(7, argv_d2);
        unlink(outfilename);
    }

    // 4) Original anchor: test mode.
    {
        char a0[] = "upx";
        char a1[] = "-t";
        char *argv_t[] = {a0, a1, infilename};
        run_upx(3, argv_t);
    }

    unlink(infilename);
    unlink(outfilename);
    return 0;
}