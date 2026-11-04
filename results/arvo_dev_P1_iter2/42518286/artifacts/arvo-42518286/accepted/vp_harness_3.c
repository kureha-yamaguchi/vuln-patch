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

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

extern int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size);

/* Route: the fuzz bytes are written verbatim to a temp file and decoded
   through the public file entry point dwg_read_file(), which builds its own
   Bit_Chain and runs dwg_decode internally (incl. decode_preR13 ->
   dwg_add_Document -> dwg_add_handleref -> dwg_new_ref).  The resulting
   Dwg_Data is then torn down with dwg_free, the frame of the known
   double-free.  As a metamorphic check the same bytes are also decoded
   in-memory and the two results must agree. */

static int
write_tmp (const uint8_t *data, size_t size, char *path, size_t pathlen)
{
  FILE *fp;
  int fd;
  snprintf (path, pathlen, "/tmp/llvmfuzz_rf_XXXXXX");
  path[pathlen - 1] = '\0';
  fd = mkstemp (path);
  if (fd < 0)
    return -1;
  fp = fdopen (fd, "wb");
  if (!fp)
    {
      close (fd);
      unlink (path);
      return -1;
    }
  if (size && fwrite (data, 1, size, fp) != size)
    {
      fclose (fp);
      unlink (path);
      return -1;
    }
  fclose (fp);
  return 0;
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg_file;
  Dwg_Data dwg_mem;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  char path[64];
  int err_file, err_mem;

  /* Same format detection as the reference harness: DWG only here. */
  if (size <= 2 || data[0] != 'A' || data[1] != 'C')
    return 0;

  if (write_tmp (data, size, path, sizeof (path)) != 0)
    return 0;

  /* New route: public file-based decoder. */
  memset (&dwg_file, 0, sizeof (dwg_file));
  err_file = dwg_read_file (path, &dwg_file);
  unlink (path);
  if (err_file >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg_file);
      return 0;
    }

  /* Metamorphic peer: in-memory decode of the identical bytes. */
  memset (&dwg_mem, 0, sizeof (dwg_mem));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  err_mem = dwg_decode (&dat, &dwg_mem);
  if (err_mem < DWG_ERR_CRITICAL)
    {
      if (dwg_file.header.version != dwg_mem.header.version)
        {
          fprintf (stderr,
                   "[oracle:file-vs-mem-version] dwg_read_file version %d != "
                   "dwg_decode version %d\n",
                   (int)dwg_file.header.version, (int)dwg_mem.header.version);
          abort ();
        }
      if (dwg_file.num_objects != dwg_mem.num_objects)
        {
          fprintf (stderr,
                   "[oracle:file-vs-mem-objects] dwg_read_file num_objects %u "
                   "!= dwg_decode num_objects %u\n",
                   (unsigned)dwg_file.num_objects,
                   (unsigned)dwg_mem.num_objects);
          abort ();
        }
    }
  dwg_free (&dwg_mem);

  dwg_free (&dwg_file);

  /* After a free, the counters must be reset. */
  if (dwg_file.num_objects != 0 || dwg_file.num_classes != 0
      || dwg_file.num_object_refs != 0)
    {
      fprintf (stderr, "[oracle:free-reset] counters not zero after dwg_free\n");
      abort ();
    }
  return 0;
}