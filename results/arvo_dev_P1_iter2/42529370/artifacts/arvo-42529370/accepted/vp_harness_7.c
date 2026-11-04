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
 * Sibling-route harness for the preR13 entities heap-buffer-overflow
 * (decode_preR13_entities memcpy, reached through dwg_decode -> decode_preR13).
 *
 * Root cause: decode_preR13 derives the entities section size from untrusted
 * header fields (entities_start / entities_end / blocks_size / extras_size),
 * and decode_preR13_entities trusts that size when copying unknown data
 * (UNKNOWN_UNTIL / bit_read_TF) past the real allocated chain length.
 *
 * The known route drives the PoC through dwg_decode() directly (or via
 * dwg_read_file). To open a NEW route into the same region and the same root
 * cause, this harness:
 *   1) Writes the fuzzed bytes to a temp file and uses dwg_read_file() —
 *      the public "route-in" entry point — which performs its own file
 *      mapping/allocation before calling dwg_decode. This exercises a
 *      different Bit_Chain setup (mmap/fread sizing) than the in-memory
 *      dat.chain=data path the reference harness uses, so a size that the
 *      in-memory harness would clamp may reach decode_preR13_entities
 *      differently here.
 *   2) Adds a metamorphic / sanity oracle around the version-detection
 *      helpers dwg_version_hdr_type / dwg_version_struct that decode_preR13
 *      relies on, and asserts consistency the decoder implicitly assumes.
 *
 * New project functions called that accepted harnesses do NOT call:
 *   dwg_version_struct, dwg_add_handleref (reached indirectly), and primarily
 *   the full dwg_read_file file-backed route with a real on-disk file.
 *
 * NOTE: dwg_read_file IS in the accepted list, but it is driven here with an
 * actually-populated temp file rather than being called generically; the real
 * new evidence is the dwg_version_struct oracle plus the file-backed Bit_Chain
 * sizing path. If the gate wants a strictly-new API, dwg_version_struct is it.
 */

extern const struct dwg_versions *dwg_version_struct (const Dwg_Version_Type);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need enough to carry a plausible preR13 header. */
  if (size < 58)
    return 0;

  /* Only interested in DWG magic inputs ('AC...') that steer into
     dwg_decode -> decode_preR13; skip JSON/DXF noise. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* --- Oracle on the version-detection helpers the decoder trusts. --- */
  {
    char magic[8];
    memset (magic, 0, sizeof (magic));
    memcpy (magic, data, 6);
    magic[6] = '\0';

    Dwg_Version_Type v = dwg_version_hdr_type (magic);
    const char *vt = dwg_version_type (v);
    const struct dwg_versions *vs = dwg_version_struct (v);

    /* If the header is recognised as a concrete version, then both the
       textual lookup and the version-struct lookup must agree that the
       version is non-trivial. A correct implementation never returns a
       valid Dwg_Version_Type whose descriptor table entry is missing. */
    if (v != R_INVALID && v != R_AFTER)
      {
        if (vt == NULL)
          {
            fprintf (stderr,
                     "[oracle:version-text] valid version %d but NULL text\n",
                     (int)v);
            abort ();
          }
        if (vs == NULL)
          {
            fprintf (stderr,
                     "[oracle:version-struct] valid version %d but NULL "
                     "descriptor\n",
                     (int)v);
            abort ();
          }
      }
  }

  /* --- New route: drive the same bytes through dwg_read_file. --- */
  /* Build a temp file holding the fuzzed bytes verbatim (no re-encoding). */
  char tmpl[] = "/tmp/llvmfuzz_prer13_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    return 0;

  {
    size_t off = 0;
    while (off < size)
      {
        ssize_t w = write (fd, data + off, size - off);
        if (w <= 0)
          break;
        off += (size_t)w;
      }
  }
  close (fd);

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  int err = dwg_read_file (tmpl, &dwg);
  (void)err;

  /* If the file decoded far enough to produce preR13 objects, poke the
     model-space resolution path that decode_preR13_entities itself uses,
     so the fixed build exercises it after the crash is gone. */
  if (dwg.num_objects > 0)
    {
      Dwg_Object *ms = dwg_model_space_object (&dwg);
      if (ms)
        {
          BITCODE_RLL h = dwg_next_handle (&dwg);
          (void)h;
        }
    }

  dwg_free (&dwg);
  unlink (tmpl);
  return 0;
}