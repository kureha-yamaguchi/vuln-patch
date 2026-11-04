#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#ifndef DISABLE_DXF
#  include "out_dxf.h"
#  ifndef DISABLE_JSON
#    include "in_json.h"
#    include "out_json.h"
#  endif
#  include "in_dxf.h"
#endif

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Exported from src/decode_r11.c / src/decode.c (EXPORT linkage). */
Dwg_Object_Ref *dwg_decode_preR13_handleref (Bit_Chain *restrict dat,
                                             int size,
                                             Dwg_Data *restrict dwg);
void dwg_resolve_objectrefs_silent (Dwg_Data *restrict dwg);

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size);

/* Read a run of preR13 handle refs starting at dat->byte.  When the read
   is fully in bounds, check that the library consumed exactly the bytes a
   correct RS/RC little-endian read must consume and returned their value. */
static void
probe_handlerefs (Bit_Chain *dat, Dwg_Data *dwg, int refsize, unsigned n)
{
  unsigned i;
  for (i = 0; i < n; i++)
    {
      size_t before = dat->byte;
      size_t need = (refsize == 2) ? 2 : 1;
      int inb = (before + need <= dat->size);
      unsigned expect = 0;
      Dwg_Object_Ref *ref;

      if (inb)
        {
          if (need == 2)
            expect = (unsigned)dat->chain[before]
                     | ((unsigned)dat->chain[before + 1] << 8);
          else
            expect = dat->chain[before];
        }
      dat->bit = 0;
      ref = dwg_decode_preR13_handleref (dat, refsize, dwg);
      if (!ref)
        break;
      if (inb)
        {
          if (dat->byte != before + need)
            {
              fprintf (stderr,
                       "[oracle:handleref-advance] size %d: byte %zu -> %zu\n",
                       refsize, before, (size_t)dat->byte);
              abort ();
            }
          if (need == 2 ? ((uint16_t)ref->r11_idx != (uint16_t)expect)
                        : ((uint8_t)ref->r11_idx != (uint8_t)expect))
            {
              fprintf (stderr,
                       "[oracle:handleref-value] size %d at %zu: got %d want "
                       "%u\n",
                       refsize, before, (int)ref->r11_idx, expect);
              abort ();
            }
        }
      if (dat->byte >= dat->size)
        break;
    }
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  char magic[8];
  int refsel;
  unsigned back;

  if (size < 8 || data[0] != 'A' || data[1] != 'C')
    return 0;

  /* Fuzzer-owned selectors (from the version padding bytes). */
  refsel = (int)(int8_t)data[6];
  back = data[7] % 8;

  /* ---- Route 1: direct preR13 handle-ref reads near end-of-buffer ---- */
  {
    Dwg_Data scratch;
    Bit_Chain hd;
    BITCODE_BL i;

    memset (&scratch, 0, sizeof (scratch));
    memset (&hd, 0, sizeof (hd));
    memcpy (magic, data, 6);
    magic[6] = '\0';
    hd.chain = (unsigned char *)data;
    hd.size = size;
    hd.from_version = dwg_version_hdr_type (magic);
    if (!hd.from_version)
      hd.from_version = R_11;
    hd.version = hd.from_version;
    scratch.header.from_version = hd.from_version;
    scratch.header.version = hd.version;
    (void)dwg_version_type (hd.from_version);

    /* CRC of the leading header as computed by the R11 decoder. */
    (void)bit_calc_CRC (0xC0C1, (unsigned char *)data,
                        size < 0x80 ? size : 0x80);

    hd.byte = (size > back) ? size - 1 - back : 0;
    probe_handlerefs (&hd, &scratch, refsel, 6);
    hd.byte = (size > back) ? size - 1 - back : 0;
    probe_handlerefs (&hd, &scratch, 2, 6);

    for (i = 0; i < scratch.num_object_refs; i++)
      free (scratch.object_ref[i]);
    free (scratch.object_ref);
  }

  /* ---- Route 2: anchored full decode, same mapping as reference ---- */
  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = (unsigned char *)data;
  dat.size = size;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* Post-decode: handle refs read at the file-declared entities end and
     near the real buffer end, on the populated document. */
  dat.bit = 0;
  dat.byte = dwg.header.entities_end;
  probe_handlerefs (&dat, &dwg, refsel, 4);
  dat.byte = (size > back) ? size - 1 - back : 0;
  probe_handlerefs (&dat, &dwg, 2, 4);

  dwg_resolve_objectrefs_silent (&dwg);
  (void)dwg_version_type (dat.from_version);

  dwg_free (&dwg);
  return 0;
}