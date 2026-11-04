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

/*
 * H8: obj_string_stream parallel-trust site, reached through the R2007
 * decoder (decode_R2007). Root cause: a length/size field taken from the
 * file is used to position/copy within the chain without a full bound check
 * against dat->size, the same class of bug as the pre-R13 entity memcpy.
 *
 * Route opened here that no accepted harness walks:
 *   dwg_decode -> decode_R2007 -> read_2007_section_objects
 *             -> dwg_decode_add_object -> obj_string_stream
 * plus the R2007-only init path read_r2007_init and the version-name
 * introspection dwg_version_type / dwg_version_hdr_type on the carved magic.
 *
 * To avoid re-finding the pre-R13 memcpy crash (and the unrelated
 * R13-R2000 bit_read_B over-read), this harness forces the AC1021 (R2007)
 * container: it rewrites the first bytes of the fuzz input to the R2007
 * magic so dwg_decode dispatches to decode_R2007, never to decode_preR13
 * and never to decode_R13_R2000. The fuzzer then owns every byte after the
 * magic, including the R2007 header, page map, object bitsize and the
 * string-stream size words that obj_string_stream trusts.
 *
 * The PoC byte->API mapping is preserved: we build a Bit_Chain whose chain
 * points at a buffer of exactly `size` bytes holding the (lightly rewritten)
 * input, and pass it to dwg_decode the same way the reference harness does.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;

  /* decode_R2007 needs a non-trivial container; the smallest real r2007
     DWGs are ~1KB. Keep work small but allow the fuzzer to grow it. */
  if (size < 128)
    return 0;

  /* Own copy so we can stamp the magic without touching libfuzzer's buffer,
     and so the chain is a plain heap buffer like the reference harness. */
  buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  /* Force the AC1021 (R2007) dialect: this is the whole point of this
     harness. By overwriting the 6-byte version magic we guarantee the
     dwg_decode dispatcher takes the VERSION (R_2007) branch -> decode_R2007,
     steering clear of decode_preR13 (the original memcpy site) and of
     decode_R13_R2000 (the unrelated bit_read_B over-read). Everything after
     offset 6 is left to the fuzzer, including the R2007 header at 0x80, the
     page map, the object bitsizes and the string-stream size words that
     obj_string_stream reads. */
  buf[0] = 'A';
  buf[1] = 'C';
  buf[2] = '1';
  buf[3] = '0';
  buf[4] = '2';
  buf[5] = '1';

  /* Reference-harness byte-to-API mapping: chain = buffer, size = size. */
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Exercise the version introspection on the carved magic: these are in
     the reachable region and confirm we are on the R2007 path before we
     drive the heavy decode. (dwg_version_type is in the 'not yet
     exercised' set.) */
  {
    char magic[8];
    Dwg_Version_Type v;
    memcpy (magic, buf, 6);
    magic[6] = '\0';
    v = dwg_version_hdr_type (magic);
    (void)dwg_version_type (v);
    /* R2007 only; if the table rejects it there is nothing to drive. */
    if (v != R_2007)
      {
        free (buf);
        return 0;
      }
  }

  /* Drive the R2007 decoder. This walks:
       decode_R2007 -> read_system_page / read_2007_section_objects
                    -> dwg_decode_add_object -> obj_string_stream
     where obj_string_stream trusts the file-controlled string size. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* Non-critical decode: drive the resulting objects a little further to
     exercise ref resolution that depends on the same trusted sizes. */
  dwg_resolve_objectrefs_silent (&dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}