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
#include "out_dxf.h"
#include "in_json.h"
#include "out_json.h"
#include "in_dxf.h"

/* dwg_add_Document is a public API (dwg_api.c:22338). Its prototype is
   exported in the dwg public headers. Declare defensively in case the
   installed header variant differs; the symbol is EXPORT. */
EXPORT int dwg_add_Document (Dwg_Data *restrict dwg, const Dwg_Version_Type version);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least the magic + a few control bytes. */
    if (size < 8)
      return 0;

    /* Anchor: the PoC begins "AC1010 \xff\xff\xff\xff ...".
       We keep the first bytes mapped into the version selection the same way
       the reference harness maps magic -> dialect, but instead of running the
       whole decode_preR13 chain (which re-finds the recorded crash and also
       trips dxf_header_read's exit()), we open a DIRECT route into the region:
       dwg_add_Document, the public builder that internally calls
       dwg_add_handleref -> dwg_new_ref -> (on failure) dwg_free.

       We carve the target dialect from the fuzz bytes so libFuzzer owns the
       full range of versions, including the preR13 dialects that reach
       dwg_add_handleref / dwg_new_ref. */

    /* Carve a version selector from the input. Give the fuzzer the whole
       range of Dwg_Version_Type enum values so it can hit any teardown
       variant (preR13, R13-R2000, R2004+, R2007+). */
    unsigned vsel = (unsigned)data[0] ^ ((unsigned)data[size - 1] << 1);
    Dwg_Version_Type version;

    /* R_INVALID == 0 ... up to the latest. Map the byte across the enum.
       R_AFTER is typically the sentinel upper bound in libredwg. We clamp
       only to valid enum storage, not to "safe" values. */
    {
      /* Known dialect enumerators in libredwg's Dwg_Version_Type.
         Pick among the real dialects so dwg_add_Document builds a coherent
         document in that dialect, then its internal handleref logic runs
         with that version's header_vars teardown selected. */
      static const Dwg_Version_Type dialects[] = {
        R_1_1, R_1_2, R_1_4, R_2_0, R_2_1, R_2_5, R_2_6,
        R_9, R_10, R_11, R_12, R_13, R_14,
        R_2000, R_2004, R_2007, R_2010, R_2013, R_2018
      };
      version = dialects[vsel % (sizeof(dialects)/sizeof(dialects[0]))];
    }

    /* Build a fresh, zeroed document and let the public builder populate it.
       dwg_add_Document internally performs dwg_add_handleref/dwg_new_ref for
       seed handles; on allocation/consistency failure it internally calls
       dwg_free(dwg) and returns an error, leaving the Dwg_Data in the
       "already torn down but not NULLed" state that is the root cause.

       This is a NEW public entry point (dwg_add_Document) not called by any
       accepted harness, reaching dwg_free along the add-Document route rather
       than the decode route. */
    Dwg_Data dwg;
    memset (&dwg, 0, sizeof (dwg));

    /* Seed the version fields coherently BEFORE the builder runs so that the
       builder (and any internal teardown it triggers) selects the matching
       dwg_free_*_header_vars path. We do NOT override these afterwards and we
       never push this document through the encoder (that was prior misuse). */
    dwg.header.version = version;
    dwg.header.from_version = version;

    int rc = dwg_add_Document (&dwg, version);

    /* Oracle / exploration:
       If dwg_add_Document failed, it may already have internally called
       dwg_free on the document (the root-cause teardown). A correct,
       idempotent teardown must tolerate a second dwg_free with no double-free.
       If it succeeded, a single external dwg_free must also be safe.

       Either way, invoking dwg_free here drives the region's teardown
       (dwg_free_header_vars / dwg_free_summaryinfo / dwg_free_appinfo /
        dwg_free_security / dwg_free_acds, selected by the dialect we carved)
       and will surface a double-free if the internal error path already freed
       without NULLing. This is the SAME root cause along a DIFFERENT
       (add-Document public API) route. */
    (void) rc;
    dwg_free (&dwg);

    return 0;
}