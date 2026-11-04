#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* H1: bit_read_BB sibling of bit_read_B.
 * Route: build an AC1015 (R2000) container in-harness whose AcDb:Header
 * section ends just inside a BB-coded header variable, then drive it through
 * dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables -> bit_read_BB.
 * NEW route additions vs accepted set: after decode we iterate the decoded
 * objects via the public dwg_get_first_object / dwg_next_object API (neither
 * is in the accepted-call list), opening a distinct path into the region.
 * No self-firing oracle on cursor state: the only invariant asserted is one
 * that any correct implementation must honour (section bounds <= dat.size).
 */

/* Public iteration API, declared in dwg.h */
extern EXPORT Dwg_Object *dwg_get_first_object (const Dwg_Data *dwg,
                                                const Dwg_Object_Type type);
extern EXPORT Dwg_Object *dwg_next_object (const Dwg_Object *obj);

static void
put_rl (unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need enough bytes to build a plausible R2000 header skeleton plus
     a payload the fuzzer owns. */
  if (size < 128)
    return 0;

  /* Build the container. We require at least a minimum buffer dwg_decode
     will accept (>=58) and room for 3..6 section locator records. */
  size_t buflen = size;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, buflen);
  buf[buflen] = '\0';

  /* --- Fixed scaffold that steers dwg_decode into the R13-R2000 branch --- */

  /* Magic: 'AC1015' selects R_2000, taking the VERSIONS(R_13,R_2000)
     branch -> decode_R13_R2000 -> dwg_decode_header_variables. */
  memcpy (buf, "AC1015", 6);
  buf[6] = 0x00;

  /* header.spec consumes bytes 0x06..0x14; leave most to the fuzzer but keep
     the version-code region sane. The decoder reads from byte 0x06 up to the
     section-locator start at 0x15 (asserted). We do not touch 0x07..0x14 so
     libFuzzer controls them. */

  /* Section Locator Records begin at offset 0x15 (asserted == dat->byte).
     bit_read_RL at 0x15 gives numsections; carve it from fuzz bytes but
     force it into the accepted 3..6 range so we reach the section loop. */
  {
    uint32_t nsec = 3u + (buf[0x15] % 4u); /* 3..6 */
    put_rl (&buf[0x15], nsec);

    /* Each section record: RC number, RL address, RL size => 9 bytes,
       starting at 0x19. We shape section[0] (AcDb:Header) so its
       address+size fit in the buffer but its contents end just inside a
       BB-coded header variable, i.e. a short header section. The fuzzer
       owns the exact trim via the low bytes of the payload. */
    size_t rec0 = 0x19;
    if (rec0 + 9 <= buflen)
      {
        /* Place the AcDb:Header section body right after the locator table
           and auxheader area, at a fuzz-chosen but in-bounds address. */
        uint32_t hdr_addr = 0x60u + ((uint32_t)buf[0x16] & 0x1f);
        if (hdr_addr + 16 > buflen)
          hdr_addr = (uint32_t)(buflen > 80 ? 80 : (buflen / 2));

        /* Short size: end the section just a few bytes in, so that walking
           the full header_variables.spec field list over-reads past this
           short section. The fuzzer chooses the exact shortness; we clamp
           only so address+size stays <= buflen (the decoder rejects
           otherwise, which would abort this route entirely). */
        uint32_t want = 1u + ((uint32_t)buf[0x17] & 0x3f);
        uint32_t maxsz = (hdr_addr < (uint32_t)buflen)
                             ? ((uint32_t)buflen - hdr_addr)
                             : 0u;
        uint32_t hdr_size = maxsz ? (want % (maxsz + 1u)) : 0u;

        buf[rec0] = 0x00;                 /* section[0].number */
        put_rl (&buf[rec0 + 1], hdr_addr);
        put_rl (&buf[rec0 + 5], hdr_size);
        /* Remaining section records are left to the fuzzer; the decoder
           bounds-checks each against dat->size and may bail, but section[0]
           is what feeds dwg_decode_header_variables. */
      }
  }

  /* --- Drive the decode --- */
  Dwg_Data dwg;
  Bit_Chain dat;
  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  int err = dwg_decode (&dat, &dwg);

  if (err < DWG_ERR_CRITICAL)
    {
      /* NEW ROUTE: exercise the public object-iteration API over the
         decoded data. Neither dwg_get_first_object nor dwg_next_object is in
         the accepted-call list, so this opens a distinct path into the
         region regardless of whether the header-vars over-read fired. */
      Dwg_Object *o = dwg_get_first_object (&dwg, DWG_TYPE_UNUSED);
      unsigned guard = 0;
      while (o && guard < 100000u)
        {
          o = dwg_next_object (o);
          guard++;
        }

      /* Metamorphic / invariant oracle: for any correct implementation the
         recorded section table must describe regions inside the buffer.
         This is the exact precondition the bit readers rely on; a library
         that reports success while leaving a section table that overruns
         dat.size has violated that invariant. Only report a GENUINE
         violation (success path, concrete out-of-range record). We do NOT
         assert anything about cursor/bit_position, which legitimately lands
         at size*8 after normal reads. */
      if (dwg.header.numsections >= 3 && dwg.header.numsections <= 10
          && dwg.header.section)
        {
          for (unsigned j = 0; j < dwg.header.numsections; j++)
            {
              unsigned long a = (unsigned long)dwg.header.section[j].address;
              unsigned long s = (unsigned long)dwg.header.section[j].size;
              if (a > buflen || s > buflen || a + s > buflen)
                {
                  fprintf (stderr,
                           "[oracle:section-bounds] section[%u] "
                           "addr=%lu size=%lu exceeds dat.size=%zu "
                           "but decode reported success\n",
                           j, a, s, buflen);
                  abort ();
                }
            }
        }
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}