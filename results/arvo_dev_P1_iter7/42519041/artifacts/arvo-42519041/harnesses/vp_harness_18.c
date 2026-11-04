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

/* H6: drive dwg_read_file -> dwg_decode -> decode_R13_R2000 with an
   R2000 (AC1015) container that declares numsections==6 so the AuxHeader
   section-5 decode runs its bit_read_B/bit_read_BS/bit_read_RC chain right
   up to the end of the input buffer.

   New route: dwg_read_file (file-based public entry, not used by other
   harnesses in this set) instead of the in-memory dwg_decode path. */

static void put_rl (unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* Need enough room for header + 6 locator records + payload. */
  if (size < 128)
    return 0;

  /* Total container length: a fixed header area big enough for the
     locator records plus whatever fuzz payload we splice in. Keep it
     modest for speed. */
  size_t payload = size;
  if (payload > 4096)
    payload = 4096;

  /* Layout:
       0x00..0x05  magic "AC1015"
       0x06..0x14  header.spec bytes (fuzz-controlled)
       0x15        numsections RL (we force 6)
       0x19..      six section locator records (number RC + address RL + size RL = 9 bytes each)
       then the AuxHeader payload region.
     We make section[5] (AuxHeader) address+size == file size so the loop
     passes the address+size<=dat->size guard but walks to the very end. */

  const size_t hdr_vars_off = 0x06;
  const size_t numsec_off   = 0x15;
  const size_t locators_off = 0x19;              /* after numsec RL */
  const size_t rec_sz       = 9;                 /* RC + RL + RL */
  const size_t locators_end = locators_off + 6 * rec_sz; /* 0x19 + 54 = 0x4F */

  /* AuxHeader payload sits right after locators + a small CRC/sentinel gap. */
  const size_t aux_addr = locators_end + 16;     /* leave a little room */
  size_t total = aux_addr + payload;
  if (total < 128)
    total = 128;

  unsigned char *buf = (unsigned char *)calloc (1, total);
  if (!buf)
    return 0;

  /* Fixed R2000 magic. */
  memcpy (buf, "AC1015", 6);

  /* Header.spec region 0x06..0x14 — let the fuzzer vary it. */
  {
    size_t n = numsec_off - hdr_vars_off;
    for (size_t i = 0; i < n && i < size; i++)
      buf[hdr_vars_off + i] = data[i];
  }

  /* numsections = 6 (RL at 0x15). */
  put_rl (buf + numsec_off, 6);

  /* Six section locator records. Sections 0..4 given tiny/empty ranges
     inside the buffer; section 5 (AuxHeader) spans to exactly file end. */
  {
    /* number bytes: 0,1,2,3,4,5 as per section_names order */
    for (unsigned j = 0; j < 6; j++)
      {
        unsigned char *rec = buf + locators_off + j * rec_sz;
        rec[0] = (unsigned char)j;                 /* number RC */
        if (j < 5)
          {
            /* small in-bounds dummy section */
            put_rl (rec + 1, (uint32_t)aux_addr);  /* address */
            put_rl (rec + 5, 0);                    /* size 0 */
          }
        else
          {
            /* AuxHeader: address..end-of-file */
            uint32_t addr = (uint32_t)aux_addr;
            uint32_t sz   = (uint32_t)(total - aux_addr); /* addr+sz == total */
            put_rl (rec + 1, addr);
            put_rl (rec + 5, sz);
          }
      }
  }

  /* Splice fuzz bytes into the AuxHeader payload region — these are the
     BS/BL/RC fields the AuxHeader spec reads, deciding where the cursor
     lands relative to the buffer end. Fuzzer owns these fully. */
  {
    size_t room = total - aux_addr;
    size_t n = payload < room ? payload : room;
    for (size_t i = 0; i < n; i++)
      buf[aux_addr + i] = data[i % size];
  }

  /* Write to a temp file and drive the file-based public entry point. */
  char tmpl[] = "/tmp/llvmfuzz_h6_XXXXXX";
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
  free (buf);

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  /* dwg_read_file -> dwg_decode -> decode_R13_R2000 -> AuxHeader loop.
     The fixed-pinned AC1015 magic guarantees we never enter the pre-R13
     path (and its unrelated teardown double-free). */
  int err = dwg_read_file (tmpl, &dwg);
  (void)err;

  dwg_free (&dwg);

  unlink (tmpl);
  return 0;
}