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

/* R2007 magic to steer dwg_decode into decode_R2007 -> read_2007_section_objects
 * -> dwg_decode_add_object -> obj_string_stream (sibling site H8). */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58) /* dwg_decode rejects below 58 bytes */
    return 0;

  /* ---- Anchor: feed the PoC bytes to the real API exactly as the
   * reference harness does, so the recorded AC1006 PoC still reaches its
   * decode_preR13 site unchanged. ---- */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
      {
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* exercise a couple of post-decode accessors cheaply */
            (void)dwg_model_space_object (&dwg);
          }
      }
    dwg_free (&dwg);
  }

  /* ---- Explore: NEW ROUTE. Build an AC1021 (R2007) container around the
   * fuzzed bytes so dwg_decode dispatches to decode_R2007, driving
   * read_r2007_init / read_2007_section_objects / obj_string_stream, which
   * no accepted harness reaches. The fuzzer owns the R2007 header fields,
   * pages map, object bitsize and the string-stream size words that control
   * obj_string_stream's data_size / str->byte positioning. ---- */
  {
    Dwg_Data dwg2;
    Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
    unsigned char *copy;

    copy = (unsigned char *)malloc (size + 1);
    if (!copy)
      return 0;
    memcpy (copy, data, size);
    copy[size] = '\0';

    /* Force the R2007 version magic at offset 0; leave the rest of the
     * bytes (the R2007 file header at 0x80, the RS-encoded system/data
     * pages, object bitsizes and string stream length words) under the
     * fuzzer's control so mutations drive obj_string_stream's untrusted
     * data_size / backward str->byte move. */
    memcpy (copy, "AC1021", 6);

    memset (&dwg2, 0, sizeof (dwg2));
    dat2.chain = copy;
    dat2.size = size;
    dat2.opts = 0;

    /* dwg_decode: magic "AC1021" -> VERSION (R_2007) -> decode_R2007 ->
     * read_r2007_init -> read_system_page / read_data_section ->
     * read_2007_section_objects -> dwg_decode_add_object ->
     * obj_string_stream. */
    (void)dwg_decode (&dat2, &dwg2);

    dwg_free (&dwg2);
    free (copy);
  }

  /* ---- Explore (2): a second R2007 variant where we also perturb the
   * version-struct selection path via dwg_version_hdr_type / version_type,
   * public entry points, and re-enter decode on an AC1024-ish steering to
   * cover the R2004/R2007 shared container init (dwg_sections_init). This
   * keeps per-input work small but diversifies the entry mode. ---- */
  if (size >= 64)
    {
      Dwg_Data dwg3;
      Bit_Chain dat3 = { NULL, 0, 0, 0, 0 };
      unsigned char *copy3 = (unsigned char *)malloc (size + 1);
      if (copy3)
        {
          memcpy (copy3, data, size);
          copy3[size] = '\0';
          /* R2010/R2013 also route through decode_R2004 after
           * read_r2007_init, a sibling container-trust path. */
          memcpy (copy3, "AC1024", 6);

          /* public version helpers (not called by accepted harnesses on
           * this constructed magic) exercise the version dispatch table */
          {
            char magic[8];
            memcpy (magic, copy3, 6);
            magic[6] = '\0';
            Dwg_Version_Type v = dwg_version_hdr_type (magic);
            (void)dwg_version_type (v);
          }

          memset (&dwg3, 0, sizeof (dwg3));
          dat3.chain = copy3;
          dat3.size = size;
          (void)dwg_decode (&dat3, &dwg3);
          dwg_free (&dwg3);
          free (copy3);
        }
    }

  return 0;
}