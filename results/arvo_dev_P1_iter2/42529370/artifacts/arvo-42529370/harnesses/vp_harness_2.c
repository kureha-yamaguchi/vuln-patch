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
#include <unistd.h>

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

/* Write the raw fuzz bytes unchanged to a temp file so that the file-based
   public entry point dwg_read_file() sees exactly the same bytes that
   dwg_decode() sees in the reference harness. */
static int
write_tmp (const unsigned char *data, size_t size, char *path, size_t pathlen)
{
  int fd;
  size_t off = 0;
  snprintf (path, pathlen, "/tmp/llvmfuzz_rf_XXXXXX");
  fd = mkstemp (path);
  if (fd < 0)
    return -1;
  while (off < size)
    {
      ssize_t w = write (fd, data + off, size - off);
      if (w <= 0)
        {
          close (fd);
          unlink (path);
          return -1;
        }
      off += (size_t)w;
    }
  close (fd);
  return 0;
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg_file;
  Dwg_Data dwg_mem;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  char path[64];
  int err_file, err_mem;
  BITCODE_BL nobj_file = 0;

  /* Only the DWG route: same detection as the reference harness. */
  if (size <= 2 || data[0] != 'A' || data[1] != 'C')
    return 0;

  if (write_tmp (data, size, path, sizeof (path)) != 0)
    return 0;

  /* Route 1 (new): file-based public entry point.
     dwg_read_file -> dwg_decode -> decode_preR13 -> decode_preR13_entities */
  memset (&dwg_file, 0, sizeof (dwg_file));
  err_file = dwg_read_file (path, &dwg_file);
  unlink (path);

  if (err_file < DWG_ERR_CRITICAL)
    {
      Dwg_Object *ms;
      nobj_file = dwg_file.num_objects;
      /* Exercise parsed state: model space lookup and handle allocation,
         the same helpers decode_preR13_entities relies on. */
      ms = dwg_model_space_object (&dwg_file);
      if (ms && ms->index >= dwg_file.num_objects)
        {
          fprintf (stderr,
                   "[oracle:ms_index] model space index %u >= num_objects %u\n",
                   (unsigned)ms->index, (unsigned)dwg_file.num_objects);
          abort ();
        }
      (void)dwg_next_handle (&dwg_file);
    }
  dwg_free (&dwg_file);

  /* Route 2: in-memory decode of the identical bytes (reference mapping). */
  memset (&dwg_mem, 0, sizeof (dwg_mem));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  err_mem = dwg_decode (&dat, &dwg_mem);

  /* Metamorphic: decoding the same bytes from a file or from memory must
     produce the same object count when both succeed. */
  if (err_file < DWG_ERR_CRITICAL && err_mem < DWG_ERR_CRITICAL
      && nobj_file != dwg_mem.num_objects)
    {
      fprintf (stderr,
               "[oracle:file_vs_mem] num_objects file=%u mem=%u\n",
               (unsigned)nobj_file, (unsigned)dwg_mem.num_objects);
      abort ();
    }
  dwg_free (&dwg_mem);
  return 0;
}