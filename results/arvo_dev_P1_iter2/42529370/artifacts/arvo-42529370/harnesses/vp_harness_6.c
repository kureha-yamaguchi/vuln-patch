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

/* Route in through the public file-reading entry point dwg_read_file
 * (src/dwg.c:200), which no accepted harness exercises. It internally
 * loads the file into a Bit_Chain and calls dwg_decode -> decode_preR13
 * -> decode_preR13_entities, the crash region. We keep the PoC bytes
 * verbatim as the file contents (same bytes-to-API mapping: raw DWG,
 * no re-encoding, no length prefix). */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58) // dwg_decode rejects anything smaller anyway
    return 0;

  /* Only feed plausible DWG magic so we actually enter the decoder,
   * same gate the reference harness uses (chain[0]=='A', chain[1]=='C'). */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  char tmpl[] = "/tmp/llvmfuzz_readfile_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    return 0;

  /* Write the fuzzed bytes to the temp file verbatim. */
  size_t off = 0;
  while (off < size)
    {
      ssize_t w = write (fd, data + off, size - off);
      if (w <= 0)
        {
          close (fd);
          unlink (tmpl);
          return 0;
        }
      off += (size_t)w;
    }
  close (fd);

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  /* Public file-based entry point: dwg_read_file maps the file and
   * dispatches to dwg_decode, reaching decode_preR13_entities for
   * preR13 (AC1006 etc.) inputs. */
  int error = dwg_read_file (tmpl, &dwg);

  if (error < DWG_ERR_CRITICAL)
    {
      /* Exercise a couple of uncovered region helpers on the decoded
       * state to open further route coverage past the decode. */
      Dwg_Object *ms = dwg_model_space_object (&dwg);
      if (ms)
        {
          BITCODE_RLL h = dwg_next_handle (&dwg);
          (void)h;
        }
    }

  dwg_free (&dwg);
  unlink (tmpl);
  return 0;
}