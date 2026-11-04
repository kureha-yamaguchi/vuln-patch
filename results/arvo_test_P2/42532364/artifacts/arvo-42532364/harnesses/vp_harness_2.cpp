/* Sibling-bug harness for the UPX ElfXX::unpack b_info / ph.version region.
   Routes the same ELF bytes into PackLinuxElf{32,64}::unpack through the
   DECOMPRESS and LIST public entry points (not the -t test path the
   reference harness uses), so the touched szb_info / old-style b_info
   selection is exercised along routes no accepted harness takes. */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "../src/headers.h"
#include "../src/conf.h"
#include "../src/file.h"
#include "../src/packmast.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64)
        return 0;

    char infilename[256];
    char outfilename[256];
    snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer.%d", (int) getpid());
    snprintf(outfilename, sizeof(outfilename), "/tmp/libfuzzer.%d.out", (int) getpid());

    FILE *fp = fopen(infilename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    // Use the very first carved byte to pick which public command path to
    // drive the same bytes through; each one re-parses the ELF and lands in
    // PackMaster, which dispatches to PackLinuxElf{32,64}::unpack / list /
    // fileInfo -- distinct routes into the touched region.
    unsigned mode = data[0] % 3u;

    char argv_progname[4] = "upx";
    char argv_decompress[3] = "-d";
    char argv_list[3] = "-l";
    char argv_info[11] = "--fileinfo";
    char argv_force[3] = "-f";
    char argv_out_opt[3] = "-o";

    // Route 1: decompress to an output file. Drives PackMaster::unpack and,
    // for already-packed-looking input, the ElfXX::unpack decompress path,
    // including the old-style 8-byte b_info selection that the fix guards.
    if (mode == 0) {
        char *argv_data[] = {argv_progname, argv_decompress, argv_force,
                             argv_out_opt, outfilename, infilename};
        try {
            upx_main(6, argv_data);
        } catch (...) {
        }
    }
    // Route 2: list. PackMaster::list -> ElfXX unpack-side header parsing.
    else if (mode == 1) {
        char *argv_data[] = {argv_progname, argv_list, infilename};
        try {
            upx_main(3, argv_data);
        } catch (...) {
        }
    }
    // Route 3: fileinfo. PackMaster::fileInfo path into the same region.
    else {
        char *argv_data[] = {argv_progname, argv_info, infilename};
        try {
            upx_main(3, argv_data);
        } catch (...) {
        }
    }

    unlink(infilename);
    unlink(outfilename);
    return 0;
}