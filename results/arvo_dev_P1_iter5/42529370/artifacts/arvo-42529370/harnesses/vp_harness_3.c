#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* Public entry points we rely on */
extern int dwg_decode (Bit_Chain *restrict dat, Dwg_Data *restrict dwg);
extern int dwg_read_file (const char *restrict filename, Dwg_Data *restrict dwg);
extern void dwg_free (Dwg_Data *dwg);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58)
    return 0;

  /* The reference harness only decodes DWG when the first two bytes are
     "AC". Preserve that so the PoC maps to the API identically. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /*
   * NEW ROUTE (not exercised by prior harnesses): drive the same fuzzed
   * bytes through the public dwg_read_file() entry point. This reaches
   * dwg_decode -> decode_preR13 -> decode_preR13_entities over a file-backed
   * Bit_Chain, exercising the EXTRAS/BLOCKS section decode paths that use
   * extras_start/extras_size and blocks_start/blocks_size (masked only to
   * 0xffffff, never bounded against dat->size).
   *
   * We splice the fuzz bytes into the container unchanged so the fuzzer
   * starts inside the pre-R13 dialect. In particular the header fields that
   * drive extras_start/extras_size/blocks_* live inside the header region
   * (offset 0x06..) and are fully owned by the fuzzer here.
   */
  {
    char tmpl[] = "/tmp/llvmfuzz_h3_XXXXXX";
    int fd = mkstemp (tmpl);
    if (fd >= 0)
      {
        ssize_t w = write (fd, data, size);
        close (fd);
        if (w == (ssize_t)size)
          {
            Dwg_Data dwg_f;
            memset (&dwg_f, 0, sizeof (dwg_f));
            /* dwg_read_file internally slurps the file into a Bit_Chain and
               calls dwg_decode. This is a distinct route to the same region
               via a public API no accepted harness calls. */
            (void)dwg_read_file (tmpl, &dwg_f);
            dwg_free (&dwg_f);
          }
        unlink (tmpl);
      }
  }

  /*
   * ANCHOR: reproduce the reference harness's exact mapping of the recorded
   * PoC bytes to the in-memory decode API. This is what keeps the seed PoC a
   * valid crasher on the vulnerable build: pass (data,size) verbatim through a
   * Bit_Chain into dwg_decode, no re-encoding, no prefix consumption.
   */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    dat.chain = (unsigned char *)data;
    dat.size = size;
    memset (&dwg, 0, sizeof (dwg));

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }
    dwg_free (&dwg);
  }

  return 0;
}