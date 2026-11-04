#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "../src/headers.h"
#include "../src/conf.h"
#include "../src/file.h"
#include "../src/packmast.h"

#include <unistd.h>
#include <sys/stat.h>

// Route: instead of only "-t" (Packer::doTest), drive the same packed
// file through list mode (PackMaster::list -> canUnpack) and then the
// real decompress mode (PackMaster::unpack -> Packer::doUnpack ->
// PackLinuxElf{32,64}::unpack) with an actual output file.
// On a fixed build all modes run, so the fuzzer explores the unpack
// writers (OutputFile paths) that "-t" never exercises.

static int run_upx(int argc, char **argv) {
  int rc = -1;
  try {
    rc = upx_main(argc, argv);
  } catch (...) {
  }
  return rc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char infilename[256];
  char outfilename[256];
  snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer.%d", getpid());
  snprintf(outfilename, sizeof(outfilename), "/tmp/libfuzzer.%d.decompressed", getpid());

  FILE *fp = fopen(infilename, "wb");
  if (!fp) {
    return 0;
  }
  fwrite(data, size, 1, fp);
  fclose(fp);
  unlink(outfilename);

  char argv_progname[4] = "upx";
  char argv_list[3] = "-l";
  char argv_decomp[3] = "-d";
  char argv_out[3] = "-o";
  char argv_test[3] = "-t";

  // 1) list mode: parses headers via canUnpack, no decompression.
  {
    char *av[] = {argv_progname, argv_list, infilename};
    run_upx(3, av);
  }

  // 2) decompress mode with a real output file: PackMaster::unpack ->
  //    Packer::doUnpack -> PackLinuxElf*::unpack(OutputFile*).
  {
    char *av[] = {argv_progname, argv_decomp, argv_out, outfilename, infilename};
    run_upx(5, av);
  }

  // 3) If decompression produced output, test-mode on the original input
  //    must also agree that it is a valid packed file; then also try
  //    listing the decompressed output (should be a plain, non-packed file).
  struct stat st;
  if (stat(outfilename, &st) == 0 && st.st_size > 0) {
    {
      char *av[] = {argv_progname, argv_test, infilename};
      run_upx(3, av);
    }
    {
      char *av[] = {argv_progname, argv_list, outfilename};
      run_upx(3, av);
    }
  }

  unlink(infilename);
  unlink(outfilename);
  return 0;
}