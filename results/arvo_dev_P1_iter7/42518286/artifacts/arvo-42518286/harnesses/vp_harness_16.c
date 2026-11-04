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

/* Public entry points declared in dwg.h */
extern EXPORT int dwg_read_file (const char *restrict filename,
                                 Dwg_Data *restrict dwg);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a magic + a little payload. */
    if (size < 8 || size > (1u << 20))
        return 0;

    /* Only accept the R13..R2000 DWG dialects here.  This deliberately
       avoids the pre-R13 (AC1010) decoder stage that contains an unrelated
       heap-buffer-overflow in decode_preR13_section_hdr, while still
       exercising the SAME root cause on a different teardown branch:
       dwg_free_header_vars (the post-R13 branch of dwg_free), whose
       handlerefs may alias entries in dwg->object_ref just like the
       pre-R13 header-variable handlerefs do. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;
    /* AC1012 (R13), AC1014 (R14), AC1015 (R2000) */
    if (!(data[2] == '1' && data[3] == '0' &&
          data[4] == '1' &&
          (data[5] == '2' || data[5] == '4' || data[5] == '5')))
        return 0;

    /* Build an in-memory file from the fuzz bytes verbatim: the magic the
       library sniffs plus the fuzzer-owned payload (the handle/table/entity
       fields that populate object_ref and header_vars).  We use a different
       public entry point than the reference harness: dwg_read_file, which
       reaches dwg_decode -> ... -> dwg_free via a file route rather than the
       in-memory dwg_decode route, opening a new path into the region. */
    char tmpl[] = "/tmp/llvmfuzz_dwgXXXXXX";
    int fd = mkstemp (tmpl);
    if (fd < 0)
        return 0;

    {
        const uint8_t *p = data;
        size_t left = size;
        while (left)
          {
            ssize_t w = write (fd, p, left);
            if (w <= 0)
              {
                close (fd);
                unlink (tmpl);
                return 0;
              }
            p += (size_t)w;
            left -= (size_t)w;
          }
    }
    close (fd);

    Dwg_Data dwg;
    memset (&dwg, 0, sizeof (dwg));

    int err = dwg_read_file (tmpl, &dwg);
    unlink (tmpl);

    if (err >= DWG_ERR_CRITICAL)
      {
        /* Still free: dwg_free must tolerate a partially-populated Dwg_Data
           after a critical decode error.  This is the teardown path that
           carries the aliased-handleref double-free risk. */
        dwg_free (&dwg);
        return 0;
      }

    /* ORACLE: after a successful decode, every global object_ref entry that
       is non-NULL must be distinct, and the num_object_refs count must not
       exceed what the table can hold.  Aliased / duplicated ref pointers in
       object_ref are exactly the precondition for the double-free root
       cause; detect them here before teardown so we catch a fix that merely
       suppressed the crash symptom rather than the duplicate ownership. */
    if (dwg.object_ref && dwg.num_object_refs)
      {
        BITCODE_BL n = dwg.num_object_refs;
        /* Cap the quadratic scan so we stay fast. */
        if (n > 4096)
            n = 4096;
        for (BITCODE_BL i = 0; i < n; ++i)
          {
            Dwg_Object_Ref *a = dwg.object_ref[i];
            if (!a)
                continue;
            for (BITCODE_BL j = i + 1; j < n; ++j)
              {
                if (dwg.object_ref[j] == a)
                  {
                    fprintf (stderr,
                             "[oracle:dup-object-ref] object_ref[%u] and "
                             "object_ref[%u] alias the same allocation %p "
                             "(double-free precondition)\n",
                             (unsigned)i, (unsigned)j, (void *)a);
                    abort ();
                  }
              }
          }
      }

    /* Now drive the real teardown, which runs the post-R13 branch
       (dwg_free_header_vars) of dwg_free -- a region function not yet
       exercised by any accepted harness. */
    dwg_free (&dwg);
    return 0;
}