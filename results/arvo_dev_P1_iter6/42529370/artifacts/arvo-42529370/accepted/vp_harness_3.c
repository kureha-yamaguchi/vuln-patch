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

/* Route under test (H4): dwg_read_file -> dwg_decode -> decode_preR13
 *   -> decode_preR13_entities -> decode_entity_preR13 (per object).
 *
 * New entry point for this set: dwg_read_file (file-based), distinct from the
 * accepted in-memory dwg_decode harnesses. We keep the PoC byte->API mapping:
 * the raw fuzz bytes (an AC1006 preR13 container) are handed to the library
 * verbatim via a temp file, so the recorded PoC is a valid seed. The library
 * reads the file into its own Bit_Chain and runs the same preR13 decode.
 *
 * The leading magic is forced to a preR13 code (AC1006 => R_11 path) so the
 * fuzzer starts inside the right dialect; everything after the magic -- the
 * header fields (blocks/extras/dwg_size), CRC area, entity sentinel, and the
 * per-entity size/handle fields consumed by decode_entity_preR13 -- is left
 * entirely fuzzer-controlled so those size/length reads can exceed the buffer.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_preR13 rejects dat->size < 0x1f0; give it room to reach the
     entities loop, but don't waste cycles on obviously-too-small inputs. */
  if (size < 0x200 || size > (1u << 20))
    return 0;

  /* Build a working buffer: force the preR13 magic, splice fuzz bytes behind
     it so header + entity fields stay under fuzzer control. We keep the first
     6 bytes as the version code the PoC uses (AC1006 => R_11 preR13 path). */
  unsigned char *buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  /* If the fuzzer mutated the magic away from a preR13 code, pin it back so
     we keep driving the targeted dialect instead of wandering into R13+ or
     being rejected at dwg_decode's version check. "AC1006" -> R_11. */
  if (!(buf[0] == 'A' && buf[1] == 'C'))
    {
      memcpy (buf, "AC1006", 6);
    }
  else
    {
      /* Keep AC but ensure a known preR13 code so decode_preR13 is taken. */
      memcpy (buf, "AC1006", 6);
    }

  /* Write to a temp file and drive the NEW public entry point dwg_read_file,
     which internally allocates/reads a Bit_Chain and calls dwg_decode. */
  char tmpl[] = "/tmp/llvmfuzz_h4_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    {
      free (buf);
      return 0;
    }

  {
    size_t off = 0;
    while (off < size)
      {
        ssize_t w = write (fd, buf + off, size - off);
        if (w <= 0)
          break;
        off += (size_t)w;
      }
  }
  close (fd);
  free (buf);

  {
    Dwg_Data dwg;
    memset (&dwg, 0, sizeof (dwg));

    /* Real public API, file-based route into the preR13 decoder region. */
    (void)dwg_read_file (tmpl, &dwg);

    dwg_free (&dwg);
  }

  unlink (tmpl);
  return 0;
}