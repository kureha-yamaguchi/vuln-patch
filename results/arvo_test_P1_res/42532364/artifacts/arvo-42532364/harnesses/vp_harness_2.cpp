#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "../src/headers.h"
#include "../src/conf.h"
#include "../src/file.h"
#include "../src/packmast.h"

// Drive the recorded PoC bytes through the SAME file-based public API as the
// reference harness (write to disk, invoke upx_main), but take DIFFERENT
// command routes into the packed-ELF decode region:
//   -l (CMD_LIST)     -> PackMaster::list
//   --fileinfo        -> PackMaster::fileInfo
//   -t (CMD_TEST)     -> PackMaster::test -> Packer::doTest -> unpack (anchor)
// All of these parse the l_info/b_info/p_info headers and reach get_le32 along
// paths the existing -t-only harness never exercises.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Carve a 1-byte mode selector from the front; the rest is the payload.
    // The recorded PoC remains a valid seed: the body (after the selector byte)
    // is still an ELF image, and mutation can also drop the selector so the raw
    // PoC flows straight into the test path.
    unsigned mode = data[0] % 3u;
    const uint8_t *payload = data;
    size_t payload_size = size;

    // Only consume the selector byte when there is enough left to be a real
    // file; otherwise feed the whole buffer unchanged (keeps the seed intact).
    if (size > 512) {
        payload = data + 1;
        payload_size = size - 1;
    } else {
        mode = 2; // small inputs: use the anchored test path
    }

    char infilename[256];
    char outfilename[256];
    snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer.%d", (int) getpid());
    snprintf(outfilename, sizeof(outfilename), "/tmp/libfuzzer.%d.out", (int) getpid());

    FILE *fp = fopen(infilename, "wb");
    if (!fp)
        return 0;
    if (payload_size)
        fwrite(payload, payload_size, 1, fp);
    fclose(fp);

    char argv_progname[4] = "upx";
    char argv_test[3]     = "-t";
    char argv_list[3]     = "-l";
    char argv_fileinfo[11]= "--fileinfo";

    char *argv_mode;
    switch (mode) {
    case 0:  argv_mode = argv_list;     break; // CMD_LIST -> PackMaster::list
    case 1:  argv_mode = argv_fileinfo; break; // CMD_FILEINFO -> PackMaster::fileInfo
    default: argv_mode = argv_test;     break; // CMD_TEST -> unpack (anchor)
    }

    char *argv_data[] = { argv_progname, argv_mode, infilename };

    try {
        upx_main(3, argv_data);
    } catch (...) {
    }

    unlink(infilename);
    unlink(outfilename);
    return 0;
}