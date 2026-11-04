#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* Header field offsets in the pre-R13 DWG container.
   decode_preR13 does `dat->byte = 0x06` then reads header.spec, and later
   `dat->size < 0x1f0` must be false, so the file must be at least 0x1f0 bytes.
   The controlling fields (blocks_start/size, extras_start/size, dwg_size)
   live inside this header region and are read as RL/RS values by header.spec /
   header_variables.  Rather than reverse the exact spec offsets, we take the
   recorded/mutated PoC bytes as the container and splice fuzz-controlled
   oversized values into several plausible RL slots so the fuzzer can drive the
   size->memcpy arithmetic.  The magic selects the PRE(R_13b1) decode_preR13
   path; dwg_read_file is the public route in. */

#define MIN_DWG 0x200   /* > 0x1f0 so decode_preR13 proceeds */

static void
put_rl (uint8_t *buf, size_t off, size_t cap, uint32_t v)
{
  if (off + 4 <= cap)
    {
      buf[off + 0] = (uint8_t)(v & 0xff);
      buf[off + 1] = (uint8_t)((v >> 8) & 0xff);
      buf[off + 2] = (uint8_t)((v >> 16) & 0xff);
      buf[off + 3] = (uint8_t)((v >> 24) & 0xff);
    }
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need at least a few control bytes plus a usable container. */
  if (size < 16)
    return 0;

  /* Build the container: fixed AC1006 magic so dwg_decode takes the
     PRE(R_13b1) -> decode_preR13 branch, then splice the rest of the fuzz
     bytes in as the body so the recorded PoC maps straight through. */
  size_t body = size;
  size_t cap = body;
  if (cap < MIN_DWG)
    cap = MIN_DWG;

  uint8_t *buf = (uint8_t *)malloc (cap);
  if (!buf)
    return 0;
  memset (buf, 0x20, cap);                 /* pad like the PoC (spaces) */
  memcpy (buf, data, body);                /* keep PoC bytes-to-API mapping */

  /* Force the version magic to AC1006 (pre-R13) regardless of mutation,
     so we stay inside the targeted decode_preR13 dialect. */
  memcpy (buf, "AC1006", 6);

  /* Carve controlling fields from the leading fuzz bytes and splice oversized
     RL values into header slots that feed blocks_start/blocks_size,
     extras_start/extras_size and dwg_size.  These drive the
     `entities_end - entities_start` and `blocks_start + blocks_size`
     arithmetic in decode_preR13.  Give the fuzzer the whole 32-bit range:
     do NOT clamp to cap/dat->size. */
  uint32_t ctl_a = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                   | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  uint32_t ctl_b = (uint32_t)data[4] | ((uint32_t)data[5] << 8)
                   | ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
  uint32_t ctl_c = (uint32_t)data[8] | ((uint32_t)data[9] << 8)
                   | ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);

  /* Pre-R13 header region begins at 0x06 (decode_preR13 sets dat->byte=0x06).
     Scatter the controlling values across the early header words so at least
     one lands in blocks_start/size, extras_start/size, dwg_size as read by
     header.spec / decode_preR13_header_variables.  Unvalidated, these produce
     the huge RL size passed to decode_preR13_entities. */
  put_rl (buf, 0x06, cap, ctl_a);   /* candidate blocks_start  */
  put_rl (buf, 0x0a, cap, ctl_b);   /* candidate blocks_size   */
  put_rl (buf, 0x0e, cap, ctl_c);   /* candidate extras_start  */
  put_rl (buf, 0x12, cap, ctl_a ^ ctl_b); /* candidate extras_size */
  put_rl (buf, 0x16, cap, ctl_b - ctl_a); /* underflow-prone dwg_size */

  /* Write to a temp file and drive the UNCOVERED public entry dwg_read_file,
     which builds the Bit_Chain from file bytes and calls dwg_decode.  This is
     a distinct route into decode_preR13 from the reference harness's direct
     dwg_decode call. */
  char tmpl[] = "/tmp/llvmfuzz_h3_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    {
      free (buf);
      return 0;
    }

  {
    size_t off = 0;
    while (off < cap)
      {
        ssize_t w = write (fd, buf + off, cap - off);
        if (w <= 0)
          break;
        off += (size_t)w;
      }
  }
  close (fd);
  free (buf);

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  /* Public, previously-uncovered route into the region. */
  int err = dwg_read_file (tmpl, &dwg);

  if (err < DWG_ERR_CRITICAL)
    {
      /* The parse succeeded or was non-critical: exercise more of the region
         through public accessors that walk the objects decode_preR13_entities
         produced, so the fixed build keeps exploring past the anchor. */
      Dwg_Object *ms = dwg_model_space_object (&dwg);
      if (ms)
        {
          (void)dwg_next_handle (&dwg);
        }
      (void)dwg_model_space_ref (&dwg);
    }

  dwg_free (&dwg);
  unlink (tmpl);
  return 0;
}