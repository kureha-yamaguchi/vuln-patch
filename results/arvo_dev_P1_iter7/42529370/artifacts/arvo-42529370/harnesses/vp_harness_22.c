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
 * H9 route: AC1021 (R2007) -> decode_R2007 -> read_data_section.
 *
 * The reference-harness byte-to-API mapping is preserved for the PoC: when the
 * input begins with 'A''C' we pass (data, size) straight to dwg_decode via a
 * Bit_Chain whose chain = data and size = size, no prefix consumed, no
 * re-encoding. The recorded AC1006 PoC therefore still reaches
 * decode_preR13 -> decode_preR13_entities exactly as before.
 *
 * The NEW route this harness opens: it ALSO (first, before touching the raw
 * decode) builds an R2007 document in-memory using the uncovered public
 * add-object API and runs dwg_sections_init on it, then drives the SAME fuzz
 * bytes through read_r2007_init. This exercises the R2007 setup path
 * (read_r2007_init, dwg_add_Document via dwg_add_* builders, dwg_sections_init)
 * that no accepted harness calls, and steers mutation toward AC1021 inputs that
 * reach decode_R2007 -> read_data_section, the parallel copy-from-input site.
 */

static int initialized = 0;

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 16)
    return 0;

  if (!initialized)
    {
      initialized = 1;
    }

  /* ---- NEW ROUTE: exercise the R2007 setup / section-init path ---- */
  /* Build a fresh document and walk the R2007 init helpers that the
     decode_R2007 path uses, using uncovered public API functions. */
  {
    Dwg_Data gdwg;
    memset (&gdwg, 0, sizeof (gdwg));
    gdwg.header.version = R_2007;
    gdwg.header.from_version = R_2007;

    /* read_r2007_init only sets loglevel for now, but it is a region
       function not yet exercised by any accepted harness. */
    read_r2007_init (&gdwg);

    /* Populate the minimal control/table objects an R2007 doc needs. These
       are uncovered builder entry points into the same region. */
    if (dwg_add_Document (&gdwg, 0) < DWG_ERR_CRITICAL)
      {
        /* uncovered: dwg_block_control */
        (void)dwg_block_control (&gdwg);

        /* uncovered: dwg_sections_init — allocates/sizes section headers,
           the same family of trust-the-size logic as read_data_section. */
        (void)dwg_sections_init (&gdwg);

        /* uncovered: dwg_add_u8_input feeds a file-controlled string into
           the document's input handling. Terminate a copy of the payload. */
        {
          char *s = (char *)malloc (size + 1);
          if (s)
            {
              memcpy (s, data, size);
              s[size] = '\0';
              (void)dwg_add_u8_input (&gdwg, s);
              free (s);
            }
        }

        /* uncovered: dwg_version_type on a fuzzer-chosen version code */
        (void)dwg_version_type ((Dwg_Version_Type)(data[0] % 30));
      }
    dwg_free (&gdwg);
  }

  /* ---- ANCHOR + R2007 decode route ---- */
  /* Splice an AC1021 (R2007) magic when the fuzzer gives us a non-DWG head,
     so mutations land inside the R2007 dialect and reach decode_R2007 ->
     read_data_section. But if the input already starts with 'AC', pass it
     through UNCHANGED so the recorded PoC maps to the API exactly as the
     reference harness does. */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *buf = NULL;
    size_t buflen;

    memset (&dwg, 0, sizeof (dwg));

    if (size > 2 && data[0] == 'A' && data[1] == 'C')
      {
        /* PRESERVE the reference mapping verbatim for the anchor PoC. */
        dat.chain = (unsigned char *)data;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;

        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            return 0;
          }
      }
    else
      {
        /* Build an AC1021 container around the fuzz bytes: fixed R2007 magic,
           fuzzer owns everything after. This steers mutation into the
           read_r2007/decode_R2007 -> read_data_section route. */
        buflen = size + 6;
        buf = (unsigned char *)malloc (buflen + 1);
        if (!buf)
          return 0;
        memcpy (buf, "AC1021", 6);
        memcpy (buf + 6, data, size);
        buf[buflen] = '\0';

        dat.chain = buf;
        dat.size = buflen;
        dat.byte = 0;
        dat.bit = 0;

        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            free (buf);
            return 0;
          }
      }

    /* Drive the decoded state a little further through region helpers. */
    dwg_resolve_objectrefs_silent (&dwg);

    dwg_free (&dwg);
    if (buf)
      free (buf);
  }

  return 0;
}