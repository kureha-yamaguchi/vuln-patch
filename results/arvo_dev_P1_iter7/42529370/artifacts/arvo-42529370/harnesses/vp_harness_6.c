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

/* Public file entry point, declared in dwg.h / decode.h. */
extern int dwg_read_file (const char *restrict filename,
                          Dwg_Data *restrict dwg);

/*
 * H5: decode_entity_preR13 with an inflated entity size field.
 *
 * Route (NEW, not used by earlier harnesses):
 *   dwg_read_file -> dwg_decode -> decode_preR13 -> decode_preR13_entities
 *                 -> dwg_decode_<ENTITY> -> decode_entity_preR13
 *
 * The earlier harnesses feed the in-memory dwg_decode; here we go through
 * the public file API dwg_read_file, which reads the file into its own
 * Bit_Chain and then dispatches to dwg_decode.  This exercises the file
 * loader path and the same preR13 entity decoding region.
 *
 * We build an AC1006 (R10) container in the harness: the fixed magic
 * selects the decode_preR13 path (PRE(R_13b1)).  The fuzzer owns:
 *   - the header RL fields at ~0x14-0x1c (entities_start/entities_end,
 *     blocks_start/size, extras_start/size),
 *   - header_vars.dwg_size / numentities (used as entities_end pre-R2.0b),
 *   - and the entity stream itself (type byte, flag byte, RS size field)
 *     that decode_entity_preR13 trusts as obj->size / address.
 *
 * We do NOT clamp any of those to "safe" values: the whole point is to let
 * the fuzzer drive an entity whose size RS runs past dat->size.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_preR13 rejects dat->size < 0x1f0; keep a floor just above it so
     the fuzzer starts inside the right dialect instead of being bounced. */
  const size_t MIN = 0x200;
  size_t total;
  unsigned char *buf;

  if (size < 1)
    return 0;

  /* Build a buffer at least MIN bytes. If the fuzz input is shorter,
     pad with 0x20 (the PoC's own filler byte) so header parsing proceeds. */
  total = size < MIN ? MIN : size;
  buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return 0;
  memset (buf, 0x20, total);
  memcpy (buf, data, size);
  buf[total] = '\0';

  /* Force the AC1006 (R10) magic so dwg_decode takes the decode_preR13
     branch regardless of what the fuzzer put in the first bytes.
     This is the container, not the controlled field. */
  memcpy (buf, "AC1006", 6);

  /* Leave the header RL fields (entities_start/end, blocks, extras) and the
     entity stream entirely under fuzzer control: whatever the mutations put
     into offsets >= 6 stays, so the inflated size / out-of-range section
     bounds flow straight into decode_preR13_entities and
     decode_entity_preR13. */

  /* dwg_read_file needs a real file. Create a unique temp file, write the
     crafted container, and feed its path through the public file API. */
  {
    char tmpl[] = "/tmp/llvmfuzz_h5_XXXXXX";
    int fd = mkstemp (tmpl);
    if (fd < 0)
      {
        free (buf);
        return 0;
      }

    {
      size_t off = 0;
      while (off < total)
        {
          ssize_t w = write (fd, buf + off, total - off);
          if (w <= 0)
            break;
          off += (size_t)w;
        }
    }
    close (fd);

    {
      Dwg_Data dwg;
      memset (&dwg, 0, sizeof (dwg));

      /* Real work on the new route: load and decode via the file API.
         This drives the fuzzed bytes through dwg_read_file ->
         dwg_decode -> decode_preR13 -> decode_preR13_entities ->
         decode_entity_preR13, which is the H5 site. */
      (void)dwg_read_file (tmpl, &dwg);

      dwg_free (&dwg);
    }

    unlink (tmpl);
  }

  free (buf);
  return 0;
}