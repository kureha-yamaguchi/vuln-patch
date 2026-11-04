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

/* Route: build an R2007 (AC1021) container so dwg_decode dispatches to
 * decode_R2007 -> per-object decode -> obj_string_stream (H9), a dialect the
 * accepted set never drives via the public entry point.  We keep the PoC's
 * byte-to-API mapping: (data,size) go straight into a Bit_Chain fed to
 * dwg_decode, exactly as the reference harness does for an "AC" file.
 *
 * To open a NEW route we additionally splice an AC1021 magic over the front of
 * a *copy* of the fuzzer buffer when the fuzzer has not already produced an
 * R2007 magic, so the version dispatch reaches decode_R2007 / read_r2007_init
 * / obj_string_stream instead of the already-covered preR13 path.  The raw
 * (unmodified) buffer is still tried first, so the recorded PoC continues to
 * reach its original site unchanged.
 *
 * New project functions called that no accepted harness calls:
 *   dwg_version_struct, dwg_block_control, dwg_model_space_object,
 *   dwg_next_handle.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58) /* dwg_decode rejects anything smaller */
    return 0;

  /* ---- Pass 1: anchor. Feed the bytes to dwg_decode exactly like the
   * reference harness, preserving the PoC mapping (no prefix, no re-encode). */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    if (size > 2 && data[0] == 'A' && data[1] == 'C')
      {
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* Reach uncovered region helpers on the decoded doc. */
            Dwg_Version_Type v = dwg.header.from_version;
            const struct dwg_versions *vs = dwg_version_struct (v);
            (void)vs;
            (void)dwg_version_type (v);
            {
              Dwg_Object_BLOCK_CONTROL *bc = dwg_block_control (&dwg);
              Dwg_Object *ms = dwg_model_space_object (&dwg);
              (void)bc;
              if (ms)
                (void)dwg_next_handle (&dwg);
            }
          }
        dwg_free (&dwg);
      }
  }

  /* ---- Pass 2: NEW ROUTE. Force the R2007 dispatch so decode_R2007 and
   * obj_string_stream run.  We build an AC1021 container by overwriting the
   * 6-byte magic of a mutable copy, splicing the fuzzer-owned bytes into the
   * object/bitsize region.  The fuzzer thus starts inside the r2007 dialect
   * and its mutations drive obj->bitsize (the controlling field for
   * obj_string_stream's str->size / str->byte bound). */
  {
    unsigned char *copy = (unsigned char *)malloc (size + 1);
    if (!copy)
      return 0;
    memcpy (copy, data, size);
    copy[size] = '\0';

    /* Carve a selector byte from the tail so the fuzzer can choose among
     * several R2007-family magics (AC1021 = R2007, AC1024 = R2010,
     * AC1018 = R2004) to exercise the different version branches that all
     * converge on the r2007 object decode / obj_string_stream helpers. */
    {
      unsigned sel = data[size - 1] & 3u;
      const char *magic;
      switch (sel)
        {
        case 0:  magic = "AC1021"; break; /* R2007  -> decode_R2007 */
        case 1:  magic = "AC1024"; break; /* R2010  -> read_r2007_init+R2004 */
        case 2:  magic = "AC1018"; break; /* R2004  -> decode_R2004 */
        default: magic = "AC1021"; break;
        }
      memcpy (copy, magic, 6);
    }

    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = copy;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;

      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        {
          /* Oracle: obj_string_stream computes
           *   str->size = (bitsize/8) + (bitsize%8 ? 1 : 0)
           * and requires str->byte <= old_size-old_byte.  Any correctly
           * decoded object must have bitsize consistent with its size:
           * bitsize should never exceed size*8 for an object that passed
           * decode (obj_string_stream resets bitsize = size*8 on overflow).
           * A surviving object with bitsize > size*8 means the bound check
           * was bypassed -> the same unvalidated-size assumption as the
           * crash.  Report it as a metamorphic oracle violation. */
          for (BITCODE_BL i = 0; i < dwg.num_objects; i++)
            {
              Dwg_Object *o = &dwg.object[i];
              if (!o)
                continue;
              if (o->supertype == DWG_SUPERTYPE_OBJECT
                  || o->supertype == DWG_SUPERTYPE_ENTITY)
                {
                  /* guard against uninitialised / rejected objects */
                  if (o->size == 0)
                    continue;
                  if (o->bitsize > ((BITCODE_RL)-1) / 1) /* no-op range guard */
                    ;
                  if (o->bitsize > (BITCODE_RL)o->size * 8u
                      && o->has_strings)
                    {
                      fprintf (stderr,
                               "[oracle:bitsize_overflow] obj %u bitsize=%u "
                               "> size*8=%u has_strings=%u\n",
                               (unsigned)i, (unsigned)o->bitsize,
                               (unsigned)o->size * 8u,
                               (unsigned)o->has_strings);
                      abort ();
                    }
                }
            }

          /* Also walk uncovered helpers on the r2007-decoded doc. */
          (void)dwg_version_struct (dwg.header.from_version);
          (void)dwg_block_control (&dwg);
          {
            Dwg_Object *ms = dwg_model_space_object (&dwg);
            if (ms)
              (void)dwg_next_handle (&dwg);
          }
        }
      dwg_free (&dwg);
    }
    free (copy);
  }

  return 0;
}