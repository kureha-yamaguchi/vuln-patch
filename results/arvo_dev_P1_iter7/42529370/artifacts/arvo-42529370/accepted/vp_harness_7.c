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

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

static void
put_rs (unsigned char *p, unsigned v)
{
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
}

static void
put_rl (unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

/* Walk decoded pre-R13 entities: resolve their layer/ltype refs (r11_idx
   coming straight from the entity stream) through the public lookup, and
   check that no decoded object claims to start beyond the input. */
static void
probe_decoded (Dwg_Data *dwg, size_t insize)
{
  BITCODE_BL i;
  Dwg_Object *ms;
  Dwg_Object_BLOCK_CONTROL *bc;

  if (!dwg->object || !dwg->num_objects)
    return;
  ms = dwg_model_space_object (dwg);
  (void)ms;
  bc = dwg_block_control (dwg);
  (void)bc;
  dwg_resolve_objectrefs_silent (dwg);

  for (i = 0; i < dwg->num_objects; i++)
    {
      Dwg_Object *obj = &dwg->object[i];
      if (obj->supertype != DWG_SUPERTYPE_ENTITY)
        continue;
      if (obj->address > insize)
        {
          fprintf (stderr,
                   "[oracle:preR13-addr] object %u address 0x%zx beyond "
                   "input size 0x%zx\n",
                   (unsigned)i, (size_t)obj->address, insize);
          abort ();
        }
      if (obj->tio.entity)
        {
          Dwg_Object_Ref *lr = obj->tio.entity->layer;
          if (lr)
            {
              Dwg_Object *lo = dwg_ref_object (dwg, lr);
              (void)lo;
            }
        }
    }
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 4)
    return 0;

  /* ---- Route 1: constructed R10/R11 container, fuzzer owns the LAYER
     table count/entry size and the whole entity stream (incl. the layer
     index bytes read by dwg_decode_preR13_handleref). ---- */
  {
    int r11 = data[0] & 1;
    unsigned layer_num = data[1];
    unsigned layer_size = (unsigned)data[2] | ((unsigned)data[3] << 8);
    const unsigned char *payload = data + 4;
    size_t plen = size - 4;
    uint32_t start;
    size_t bufsize;
    unsigned char *buf;

    if (plen > 8192)
      plen = 8192;
    start = r11 ? 0x610 : 0x600;
    bufsize = (size_t)start + plen;
    buf = (unsigned char *)calloc (1, bufsize);
    if (buf)
      {
        memcpy (buf, r11 ? "AC1009" : "AC1006", 6);
        put_rl (buf + 0x14, start);                   /* entities_start */
        put_rl (buf + 0x18, start + (uint32_t)plen);  /* entities_end */
        put_rl (buf + 0x1c, 0);                       /* blocks_start */
        put_rl (buf + 0x20, 0);                       /* blocks_size */
        put_rl (buf + 0x24, 0);                       /* extras_start */
        put_rl (buf + 0x28, 0);                       /* extras_size */
        /* LAYER table header at 0x36: RS size, RS number, RS flags, RL addr */
        put_rs (buf + 0x36, layer_size);
        put_rs (buf + 0x38, layer_num);
        put_rs (buf + 0x3a, 0);
        put_rl (buf + 0x3c, 0x500);
        memcpy (buf + start, payload, plen);

        memset (&dwg, 0, sizeof (dwg));
        dat.chain = buf;
        dat.size = bufsize;
        dat.byte = 0;
        dat.bit = 0;
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          probe_decoded (&dwg, bufsize);
        dwg_free (&dwg);
        free (buf);
      }
  }

  /* ---- Route 2 (anchor): raw bytes exactly as the reference harness. ---- */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;
      dat.opts = 0;
      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        probe_decoded (&dwg, size);
      dwg_free (&dwg);
    }
  return 0;
}