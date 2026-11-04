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
 * H8: obj_string_stream in src/decode_r2007.c
 * route: dwg_decode -> decode_R2007 -> read_2007_section_objects
 *          -> dwg_decode_add_object -> obj_string_stream
 *
 * obj_string_stream trusts a size/position word taken from the object tail
 * (data_size from the RS, with hi_size) and moves str->byte backward by it,
 * the same "length from file used to position/copy within chain" root cause
 * as the pre-R13 memcpy of header-trusted section bounds.
 *
 * To reach that site we must take the R2007 branch inside dwg_decode:
 *   VERSION (R_2007) { return decode_R2007 (dat, dwg); }
 * which is selected by the "AC1021" version magic at offset 0.
 *
 * We construct an AC1021 container IN THE HARNESS: fixed magic, then splice
 * the fuzz bytes behind it so the fuzzer owns the R2007 file header, the
 * Reed-Solomon encoded section header at 0x80, the pages map, the object
 * bitsize and the string-stream size words. The fuzzer starts inside the
 * right dialect instead of having to discover R2007 from the pre-R13 PoC.
 *
 * We deliberately do NOT drive the pre-R13 or R13-R2000 stages (those are
 * already-covered / unrelated-bug routes). We force the R2007 branch only.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode rejects anything < 58 bytes; R2007 needs much more to reach
     the section/object decode. Keep a sane floor. */
  if (size < 128)
    return 0;

  /* Build an AC1021 (R2007) container: 6-byte magic + fuzz-owned remainder.
     We keep the reference harness's byte-to-API mapping (hand the whole
     buffer to dwg_decode via a Bit_Chain) but prepend the version magic so
     the fuzzer's mutations drive the R2007 header/pages/objects rather than
     having to re-discover the dialect. */
  size_t buflen = size; /* first 6 bytes become the magic */
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Force the R2007 version magic at offset 0 so dwg_decode dispatches to
     decode_R2007. Everything after byte 6 stays fuzzer-controlled: the
     R2007 file header, RS-encoded section header at 0x80, pages map, object
     bitsize and the string-stream size words that obj_string_stream trusts. */
  memcpy (buf, "AC1021", 6);

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;
  /* Pin the target version so dwg_decode cannot wander into other branches
     via a mutated magic: from_version is read from the magic bytes we set,
     but set the output version explicitly too. */
  dwg.header.version = R_2007;

  int err = dwg_decode (&dat, &dwg);

  /* On the fixed build, where the pre-R13 memcpy crash is gone, the whole
     harness runs; explore the decoded R2007 object graph a little so the
     fuzzer gets coverage feedback past the decode call. Only touch what the
     library owns and only if decode did not fail critically. */
  if (err < DWG_ERR_CRITICAL)
    {
      /* Walk resolved references: this exercises the object graph that the
         R2007 object decode (and thus obj_string_stream) populated, without
         re-encoding. */
      Dwg_Object *mspace = dwg_model_space_object (&dwg);
      (void)mspace;

      /* Metamorphic / consistency oracle on the string-stream contract:
         obj_string_stream sets obj->has_strings and, when it accepts a
         string region, must keep obj->bitsize consistent with obj->size.
         For any correctly decoded object, bitsize must not exceed the whole
         input measured in bits (the chain it was read from). A bitsize that
         implies a position past the entire input is a length-from-file that
         was trusted without clamping -- the H8 root cause, surfaced even if
         no sanitizer fired. */
      for (BITCODE_BL i = 0; i < dwg.num_objects; i++)
        {
          Dwg_Object *o = &dwg.object[i];
          if (!o)
            continue;
          /* bitsize is in bits; the source chain is buflen bytes. A bitsize
             that exceeds the input by a wide margin can only come from an
             untrusted file length used to size/position the string stream. */
          if (o->bitsize != 0
              && (size_t)(o->bitsize / 8) > buflen
              && o->has_strings)
            {
              fprintf (stderr,
                       "[oracle:r2007-strstream] obj[%u] bitsize %u bits "
                       "(%u bytes) exceeds input %zu bytes with has_strings\n",
                       (unsigned)i, (unsigned)o->bitsize,
                       (unsigned)(o->bitsize / 8), buflen);
              abort ();
            }
        }
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}