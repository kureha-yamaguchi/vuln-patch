#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

#include <dwg_api.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

extern int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size);

/* Simple cursor over the fuzz bytes (read-only, never consumes the
   main input passed to dwg_decode). */
typedef struct
{
  const uint8_t *p;
  size_t n;
  size_t pos;
} cursor_t;

static uint8_t
cur_u8 (cursor_t *c)
{
  if (!c->n)
    return 0;
  uint8_t v = c->p[c->pos % c->n];
  c->pos++;
  return v;
}

static uint32_t
cur_u32 (cursor_t *c)
{
  uint32_t v = 0;
  for (int i = 0; i < 4; i++)
    v = (v << 8) | cur_u8 (c);
  return v;
}

/* Insert fuzz-controlled handlerefs into a Dwg_Data via the public
   dwg_add_handleref API.  Every returned ref is registered in
   dwg->object_ref, so dwg_free must free each of them exactly once. */
static void
add_fuzzed_refs (Dwg_Data *dwg, cursor_t *c)
{
  unsigned nrefs = cur_u8(c) & 0x0f; /* keep per-input work small */
  Dwg_Object *mspace = dwg_model_space_object (dwg);

  for (unsigned i = 0; i < nrefs; i++)
    {
      int code = (int) (cur_u8 (c) & 0x0f);
      BITCODE_RLL absref = (BITCODE_RLL) cur_u32 (c);
      /* Let obj alternate between NULL and the model space object so
         different owner contexts are exercised. */
      Dwg_Object *owner = (cur_u8 (c) & 1) ? mspace : NULL;

      /* dwg_add_handleref returns a ref that is simultaneously stored
         in dwg->object_ref and handed back to the caller; if any owner
         keeps a second copy, dwg_free double-frees it (H3/H4/H5). */
      (void) dwg_add_handleref (dwg, code, absref, owner);
    }
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- Route A: the programmatic add API (H5: dwg_add_Document) ----
     Build a pre-R13 document with dwg_add_Document, splice fuzz-driven
     handlerefs into its object_ref table, then free it.  This exercises
     dwg_free -> dwg_free_preR13_header_vars and the object_ref free loop
     along a non-decode path the reference harness never takes. */
  {
    cursor_t c = { data, size, 0 };

    Dwg_Data *dwg = dwg_add_Document (R_11 /* pre-R13 */, 0 /* imperial */,
                                      0 /* loglevel */);
    if (dwg)
      {
        add_fuzzed_refs (dwg, &c);
        /* dwg_add_Document heap-allocates the Dwg_Data; free the whole
           thing (dwg_free frees contents, then we release the struct). */
        dwg_free (dwg);
        free (dwg);
      }
  }

  /* ---- Route B: anchor on the recorded PoC's decode path ----
     Keep the reference harness's bytes->API mapping intact so the seeded
     PoC still reaches dwg_decode -> decode_preR13 and the aliased
     header-var / object_ref double-free. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };

      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *) data;
      dat.size = size;

      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        {
          /* Decode succeeded far enough to have populated header_vars
             and object_ref; stress the same single-ownership assumption
             by appending more fuzzed refs before the free. */
          cursor_t c = { data, size, 3 };
          add_fuzzed_refs (&dwg, &c);
        }
      dwg_free (&dwg);
    }

  return 0;
}