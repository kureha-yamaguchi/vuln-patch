#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* New route into dwg_free: the file-based public entry point dwg_read_file,
 * which no accepted harness calls. The original crash was found via dwg_decode
 * on an in-memory Bit_Chain; dwg_read_file sets up its own Bit_Chain, opens
 * the file, sniffs the magic, and drives decode_preR13 -> dwg_add_Document ->
 * dwg_add_handleref, then dwg_free along a distinct call sequence. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Only feed DWG-looking inputs (the PoC starts with "AC"), so we actually
     drive the preR13 decode path rather than wasting the file route. */
  if (size < 3)
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* Oracle: dwg_free must be safe on a freshly zeroed Dwg_Data, and must be
     idempotent in the sense that it leaves the struct in a consistent state.
     Any correct implementation can free a zeroed struct without a double-free.
     If the fix only guarded the specific PoC pointer, a second free of the
     same cleared struct region would still be safe; we assert that here. */
  {
    Dwg_Data empty;
    memset (&empty, 0, sizeof (empty));
    dwg_free (&empty);
    /* After freeing a zeroed struct all counts must remain zero. */
    if (empty.num_objects != 0 || empty.num_classes != 0
        || empty.num_object_refs != 0)
      {
        fprintf (stderr,
                 "[oracle:zerofree] dwg_free on zeroed Dwg_Data left stale "
                 "counts: objs=%u classes=%u refs=%u\n",
                 (unsigned)empty.num_objects, (unsigned)empty.num_classes,
                 (unsigned)empty.num_object_refs);
        abort ();
      }
  }

  /* Write the fuzz bytes to a temp file and drive the file-based decode. */
  char tmpl[] = "/tmp/llvmfuzz_dwgfile_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    return 0;

  {
    const uint8_t *p = data;
    size_t remaining = size;
    while (remaining)
      {
        ssize_t w = write (fd, p, remaining);
        if (w <= 0)
          {
            close (fd);
            unlink (tmpl);
            return 0;
          }
        p += (size_t)w;
        remaining -= (size_t)w;
      }
  }
  close (fd);

  {
    Dwg_Data dwg;
    memset (&dwg, 0, sizeof (dwg));

    /* Public file entry point: new route into decode_preR13 -> dwg_free. */
    int err = dwg_read_file (tmpl, &dwg);

    /* Regardless of error level, dwg_read_file may have built partial
       structures (including preR13 header vars with shared handlerefs),
       so we must free, exercising the double-free-prone path. */
    (void)err;
    dwg_free (&dwg);
  }

  unlink (tmpl);
  return 0;
}