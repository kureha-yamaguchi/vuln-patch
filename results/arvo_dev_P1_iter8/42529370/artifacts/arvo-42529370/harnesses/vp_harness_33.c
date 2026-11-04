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

/* Public / region entry points we newly exercise:
 *   dwg_version_hdr_type, dwg_version_struct  (version probing)
 *   read_r2007_init                           (R2010+ init, uncovered)
 *   dwg_decode -> decode_R2004 -> read_data_section (H8 route, uncovered)
 */
extern Dwg_Version_Type dwg_version_hdr_type (const char *hdr);
extern const struct dwg_versions *dwg_version_struct (const Dwg_Version_Type version);
extern void read_r2007_init (Dwg_Data *restrict dwg);

/* Build an R2004-container scaffold and splice fuzzer bytes into the
 * section/page-size fields that read_data_section trusts (data_size,
 * page decomp sizes). We do not clamp them. */
static unsigned char *
make_r2004_container (const uint8_t *data, size_t size, size_t *out_size,
                      const char *magic6)
{
  /* R2004 decoder requires a reasonably sized buffer to walk the
   * file header, section map and page map. Give it a padded buffer
   * whose header area is fuzzer-controlled. */
  size_t cap = size < 0x400 ? 0x400 : size;
  unsigned char *buf = (unsigned char *)malloc (cap);
  if (!buf)
    return NULL;
  memset (buf, 0, cap);
  if (size)
    memcpy (buf, data, size);
  /* Force the magic so dwg_decode routes into decode_R2004 / r2007. */
  memcpy (buf, magic6, 6);
  *out_size = cap;
  return buf;
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 8)
    return 0;

  /* ---- ANCHOR: feed the PoC bytes to dwg_decode exactly like the
   * reference harness does (raw buffer, real size, no re-encoding). ---- */
  if (data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;

      /* Only drive the real decode for the preR13 dialect (AC1006 etc.)
       * and the R2004/r2007 dialects we are probing.  Skip the
       * R13..R2000 header-variable dialects (AC1012/AC1014/AC1015)
       * which lead to the unrelated bit_read_B/BB overreads. */
      char m[8];
      memcpy (m, data, 6);
      m[6] = '\0';
      Dwg_Version_Type v = dwg_version_hdr_type (m);
      int route_ok = 0;
      /* preR13 family and R2004+ families are the routes of interest. */
      if (v && v <= R_11)
        route_ok = 1;                 /* preR13: the PoC's own anchor */
      else if (v >= R_2004)
        route_ok = 1;                 /* R2004 / R2007 / R2010+: H8 route */

      if (route_ok)
        {
          (void)dwg_version_struct (v);
          if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
            {
              /* decode succeeded enough; nothing further owned by us */
            }
          dwg_free (&dwg);
          return 0;
        }
      /* R13..R2000 and unknown: don't drive the decoder (avoid the
       * unrelated header-variables overread). Fall through to the
       * synthetic R2004 container route below. */
      dwg_free (&dwg);
    }

  /* ---- EXPLORE: open the H8 route into read_data_section by forcing an
   * R2004/r2007 container, letting the fuzzer own the section/page size
   * fields the r2007 reader trusts. ---- */
  {
    /* Pick an R2004-family magic from one carved byte so mutation can
     * flip between R2004 and R2007 containers. */
    const char *magics[] = { "AC1018", "AC1021", "AC1024", "AC1027" };
    const char *magic6 = magics[data[size - 1] & 3];

    size_t cont_size = 0;
    unsigned char *buf = make_r2004_container (data, size, &cont_size, magic6);
    if (!buf)
      return 0;

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = cont_size;
    dat.byte = 0;
    dat.bit = 0;

    /* For R2010+ magics the dispatcher calls read_r2007_init before
     * decode_R2004; call it explicitly to ensure the uncovered init
     * runs on our dwg regardless of dispatcher version gating. */
    Dwg_Version_Type cv = dwg_version_hdr_type (magic6);
    if (cv >= R_2010)
      read_r2007_init (&dwg);

    /* Drive the container through the real decoder: dwg_decode ->
     * decode_R2004 / decode_R2007 -> read_data_section, the H8 site
     * whose section->data_size and page copy lengths come from our
     * (fuzzer-owned) section/page maps. */
    (void)dwg_decode (&dat, &dwg);

    dwg_free (&dwg);
    free (buf);
  }

  return 0;
}