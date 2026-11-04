/* Variant-analysis harness for PackLinuxElf{32,64}::unpack.
   Keeps the reference harness's byte mapping (raw input written verbatim to a
   temp file, then handed to upx_main), and drives the same file through the
   two unpack routes: "-t" (test -> Packer::doTest -> unpack) and "-d"
   (decompress -> PackMaster::unpack). This opens the direct route into the
   patched PackLinuxElf*::unpack / get_te16 / get_le32 region. */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "../src/headers.h"
#include "../src/conf.h"
#include "../src/file.h"
#include "../src/packmast.h"

#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a plausible ELF-ish header to have any chance of reaching
    // the unpack path; but don't over-filter -- let mutations explore.
    if (size < 64)
        return 0;

    char infilename[256];
    char outfilename[256];
    snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer.%d", (int) getpid());
    snprintf(outfilename, sizeof(outfilename), "/tmp/libfuzzer.%d.out", (int) getpid());

    FILE *fp = fopen(infilename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    char argv_progname[4] = "upx";

    // Route 1: test (-t) -> Packer::doTest -> PackLinuxElf*::unpack
    {
        char argv_test[3] = "-t";
        char *argv_data[] = {argv_progname, argv_test, infilename};
        try {
            upx_main(3, argv_data);
        } catch (...) {
        }
    }

    // Route 2: decompress (-d) with explicit output -> PackMaster::unpack ->
    // PackLinuxElf*::unpack along the "main executable" path. This reaches the
    // same patched region via a different command verb, so the fix's
    // ph.version gate is exercised on a distinct call site.
    {
        char argv_dec[3] = "-d";
        char argv_opt_o[3] = "-o";
        char argv_force[3] = "-f";
        char *argv_data[] = {argv_progname, argv_dec, argv_force,
                             argv_opt_o, outfilename, infilename};
        try {
            upx_main(6, argv_data);
        } catch (...) {
        }
    }

    unlink(infilename);
    unlink(outfilename);
    return 0;
}