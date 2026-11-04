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

/* dwg_api.h declares dwg_add_Document, dwg_add_handleref, etc. */
#include <dwg_api.h>

/* Route H6 variant: build a pre-R13 Dwg_Data programmatically via the
 * public add-API (dwg_add_Document / dwg_add_handleref / dwg_new_ref) and
 * deliberately create the aliasing condition the root cause describes:
 * a handleref that lives both in dwg->object_ref (registered by dwg_new_ref)
 * AND is retained as a second owner.  Then hand the document to dwg_free and
 * let the teardown region (dwg_free -> dwg_free_header_vars /
 * dwg_free_preR13_header_vars -> the object_ref free loop) run.
 *
 * This route never calls dwg_decode and therefore never enters
 * decode_preR13_section_hdr, the unrelated heap-buffer-overflow in the
 * parser.  Instead it stresses the same single-ownership assumption in
 * dwg_free that the recorded double-free violates.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Carve controlling fields from the fuzz input. */
    if (size < 8)
        return 0;

    /* Byte 0 selects the dialect/version so the fuzzer can exercise both the
     * pre-R13 branch (dwg_free_preR13_header_vars) and the R13+ branch
     * (dwg_free_header_vars) of dwg_free. */
    Dwg_Version_Type ver;
    switch (data[0] & 3)
      {
      case 0: ver = R_11;   break; /* pre-R13 path  */
      case 1: ver = R_13;   break; /* R13+ path     */
      case 2: ver = R_2000; break;
      default: ver = R_2004; break;
      }

    /* Handle code and absolute handle value come straight from fuzz bytes;
     * give the full range so aliasing/boundary cases are reachable. */
    int code =
        (int)(data[1] & 0x0f);
    unsigned long absref =
        ((unsigned long)data[2]) |
        ((unsigned long)data[3] << 8) |
        ((unsigned long)data[4] << 16) |
        ((unsigned long)data[5] << 24);

    unsigned num_refs = (unsigned)(data[6] & 0x1f); /* 0..31 extra refs */

    /* Build the document.  dwg_add_Document is the public programmatic
     * constructor named in the crash call chain (dwg_api.c:22338). */
    Dwg_Data *dwg = dwg_add_Document (ver, 0 /*metric/imperial flag*/, 0 /*loglevel*/);
    if (!dwg)
        return 0;

    /* Register a batch of handlerefs into the global object_ref table via the
     * same producer path that aliases pointers (dwg_add_handleref ->
     * dwg_new_ref).  The handle values are fuzzer-controlled so duplicate /
     * overlapping handles (the aliasing that the root cause depends on) can
     * arise naturally. */
    for (unsigned i = 0; i <= num_refs; i++)
      {
        unsigned long h = absref;
        if (size > 8 + i)
            h ^= (unsigned long)data[8 + (i % (size - 8))] << ((i & 3) * 8);

        /* dwg_add_handleref returns a ref that is simultaneously stored in
         * dwg->object_ref and returned to the caller: the exact
         * single-ownership assumption the crash violates. */
        (void) dwg_add_handleref (dwg, (BITCODE_RC)(code), (BITCODE_RLL)h, NULL);
      }

    /* Hand the fully-constructed document to the teardown region.  This is the
     * crash frame (dwg_free, free.c:1474) reached via the programmatic
     * add-API entry rather than via dwg_decode's pre-R13 parser, so any
     * double-free here stems from the ownership/aliasing root cause and not
     * from the decoder bounds bug. */
    dwg_free (dwg);
    free (dwg);

    return 0;
}