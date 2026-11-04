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

/* Route into the region via the public file loader dwg_read_file(), which
   internally sizes the Bit_Chain from the on-disk file and then calls
   dwg_decode() -> decode_preR13() -> decode_preR13_entities(). This is a
   distinct entry path from the in-memory dwg_decode() call used by the
   reference harness: the dat.size here comes from the file length discovered
   by the loader rather than the fuzzer-provided buffer length, exercising the
   same preR13 entities-section memcpy sizing along a different route. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  char tmpl[] = "/tmp/llvmfuzz_predwgXXXXXX";
  int fd;
  ssize_t w;

  /* Keep the same bytes-to-API mapping as the reference seed: the PoC is a
     raw DWG image (starts with "AC1006..."). We only accept inputs that look
     like a DWG magic, so the DXF/JSON branches aren't our concern. */
  if (size < 58)
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  fd = mkstemp (tmpl);
  if (fd < 0)
    return 0;

  /* Write the fuzz bytes verbatim; dwg_read_file will size the Bit_Chain
     from the actual file length. No re-encoding, no length prefix. */
  {
    size_t off = 0;
    while (off < size)
      {
        w = write (fd, data + off, size - off);
        if (w <= 0)
          {
            close (fd);
            unlink (tmpl);
            return 0;
          }
        off += (size_t)w;
      }
  }
  close (fd);

  memset (&dwg, 0, sizeof (dwg));
  dwg.opts = 0;

  /* The anchored route: file loader -> dwg_decode -> decode_preR13 ->
     decode_preR13_entities (the crash site). On a fixed build the whole
     harness completes and the fuzzer explores onward from here. */
  if (dwg_read_file (tmpl, &dwg) < DWG_ERR_CRITICAL)
    {
      /* Only touch decoded state when the loader reported success-ish, so we
         don't misread rejected inputs. Exercise a couple of public preR13
         accessors that walk the freshly decoded object vector along the same
         region (model space / block control resolution the entities decoder
         populated). */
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