#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "../src/headers.h"
#include "../src/conf.h"
#include "../src/file.h"
#include "../src/packmast.h"

// Harness: same bytes-to-API mapping as the reference target (raw input
// written verbatim to a temp file, then upx_main on it). It drives the parsed
// packed ELF through several entry points that all reach
// PackLinuxElf{32,64}::unpack and its l_info/p_info/b_info reading:
//   1) "-t"   : PackMaster::test   -> Packer::doTest   -> unpack(nullptr)
//   2) "-d -o": PackMaster::unpack -> Packer::doUnpack -> unpack(fo)
//      (real OutputFile, so the write-side paths are exercised too)
//   3) "-l"   : PackMaster::list   -> canUnpack + header parsing

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // do_one_file rejects inputs smaller than 512 bytes anyway.
    if (size < 512)
        return 0;

    char infilename[256];
    char outfilename[256];
    snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer.%d", getpid());
    snprintf(outfilename, sizeof(outfilename), "/tmp/libfuzzer.%d.decompressed", getpid());

    FILE *fp = fopen(infilename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    char argv_progname[4] = "upx";
    char argv_quiet[4] = "-qq";

    // 1) Test mode: the most direct route into PackLinuxElf32/64::unpack.
    {
        char argv_test[3] = "-t";
        char *argv_data[] = {argv_progname, argv_quiet, argv_test, infilename, nullptr};
        try {
            upx_main(4, argv_data);
        } catch (...) {
        }
    }

    // 2) Decompress mode with a real output file: same unpack() but with a
    //    non-null OutputFile, so different branches (writes, seeks) are taken.
    {
        unlink(outfilename);
        char argv_decomp[3] = "-d";
        char argv_force[3] = "-f";
        char argv_out[3] = "-o";
        char *argv_data[] = {argv_progname, argv_quiet, argv_decomp, argv_force,
                             argv_out, outfilename, infilename, nullptr};
        try {
            upx_main(7, argv_data);
        } catch (...) {
        }
        unlink(outfilename);
    }

    // 3) List mode: re-parses the same packed headers via a sibling entry point.
    {
        char argv_list[3] = "-l";
        char *argv_data[] = {argv_progname, argv_quiet, argv_list, infilename, nullptr};
        try {
            upx_main(4, argv_data);
        } catch (...) {
        }
    }

    unlink(infilename);
    unlink(outfilename);
    return 0;
}