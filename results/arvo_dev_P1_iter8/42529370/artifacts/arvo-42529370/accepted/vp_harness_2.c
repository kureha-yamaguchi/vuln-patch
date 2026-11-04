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

/* We route through dwg_read_file (a public entry point NOT used by the
 * accepted harnesses) so the whole pipeline runs file->dwg_decode->
 * decode_preR13->decode_preR13_section_hdr for the AC1006 preR13 dialect.
 *
 * We build the container in-harness: fixed AC1006 magic so dwg_decode takes
 * the PRE(R_13b1) branch into decode_preR13, then splice fuzz bytes into the
 * header.spec region and the 5 per-table section headers (3 RS + 1 RL each)
 * that decode_preR13_section_hdr reads before the entities section. Those
 * table counts/addresses are given the full fuzz range (not clamped), so a
 * count/size larger than the buffer drives an overread at this sibling site.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_preR13 requires dat->size >= 0x1f0 to proceed past the tables;
     give ourselves a generous fixed container and splice fuzz over it. */
  const size_t CONTAINER = 0x400; /* 1024 bytes, > 0x1f0 */
  if (size < 64)
    return 0;

  unsigned char *buf = (unsigned char *)malloc (CONTAINER);
  if (!buf)
    return 0;
  memset (buf, 0x20, CONTAINER); /* spaces, as the real header pads with */

  /* 1) Fixed magic: AC1006 selects the preR13 (R_11-era) path. */
  memcpy (buf, "AC1006", 6);
  buf[6] = 0x00;
  buf[7] = 0x00;

  /* 2) Fill the header/body region with fuzz bytes starting at offset 0x08.
     decode_preR13 reads header.spec starting at dat->byte = 0x06, and then
     the 5 table section headers (each 3*RS + 1*RL) via
     decode_preR13_section_hdr. By handing the fuzzer the whole range from
     0x08 onward we let it own:
       - header.spec fields (blocks_start/size, extras_start/size,
         entities offsets consumed later)
       - the per-table counts/addresses the section_hdr loop iterates
     without clamping any of them to "safe" values. */
  {
    size_t avail = size;
    size_t off = 8;
    size_t n = avail;
    if (off + n > CONTAINER)
      n = CONTAINER - off;
    memcpy (buf + off, data, n);
  }

  /* Keep the magic intact even if fuzz overlapped it (it starts at 8, so
     bytes 0..7 are already fixed above). */

  /* 3) Write to a temp file and drive dwg_read_file -- the new route.
     dwg_read_file mmaps/reads the file into a Bit_Chain and calls
     dwg_decode, so the decode_preR13_section_hdr table loop sees our
     fuzz-controlled counts/addresses against a bounded buffer. */
  char tmpl[] = "/tmp/llvmfuzz_h3_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    {
      free (buf);
      return 0;
    }

  {
    size_t written = 0;
    while (written < CONTAINER)
      {
        ssize_t w = write (fd, buf + written, CONTAINER - written);
        if (w <= 0)
          break;
        written += (size_t)w;
      }
  }
  close (fd);
  free (buf);

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  /* dwg_read_file: public entry point not exercised by prior harnesses.
     It owns and frees its own input chain; we must dwg_free the Dwg_Data. */
  (void)dwg_read_file (tmpl, &dwg);
  dwg_free (&dwg);

  unlink (tmpl);
  return 0;
}