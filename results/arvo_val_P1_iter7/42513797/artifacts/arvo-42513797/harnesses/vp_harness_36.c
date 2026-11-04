#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Silence the library's error handler so per-input work stays fast and we
   don't spam stderr; this also keeps the fuzzer from being slowed down. */
static void QuietLog(cmsContext id, cmsUInt32Number code, const char* text) {
    (void)id; (void)code; (void)text;
}

/* The set of tag signatures we probe. The psid path is the PoC's own site;
   the others (desc/cprt/wtpt/A2B0/DToB0/mpet via their tags) open sibling
   type-confusion routes through SaveTags' writer dispatch, but this harness's
   primary job is to drive the aliased cached psid tag into the ToMem save. */
static const cmsTagSignature kTags[] = {
    cmsSigProfileSequenceIdTag,   /* psid  -- PoC's own crash site */
    cmsSigProfileSequenceDescTag, /* pseq */
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigBToA0Tag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigMediaWhitePointTag,
    cmsSigRedColorantTag,
    cmsSigGreenColorantTag,
    cmsSigBlueColorantTag,
    cmsSigGamutTag,
};
#define NTAGS (sizeof(kTags)/sizeof(kTags[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        cmsSetLogErrorHandler(QuietLog);
        inited = 1;
    }

    if (size < 4)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping: the fuzz input IS the
       ICC profile, passed verbatim. The PoC already carries 'acsp' magic, a
       LUT8-typed tag at a shared offset, and a psid directory entry aliasing
       it. We do NOT re-encode, splice, or length-prefix the bytes -- the
       fuzzer owns the header/version/offsets/signatures. We only choose the
       save route. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Cook every tag into memory first. This is what forces _cmsReadHeader's
       TagLinked aliases to resolve and TagPtrs[n] to be populated, so that a
       later read of the aliasing signature takes the cached-object path that
       returns a type-confused cmsPipeline instead of a cmsSEQ. The order
       matters: the *target* (the LUT-typed) tag must be cooked before the
       aliasing signature is requested, so we iterate the whole table. */
    cmsUInt32Number nTags = cmsGetTagCount(hProfile);
    if (nTags > 0) {
        for (cmsUInt32Number i = 0; i < nTags && i < 128; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            if (sig != (cmsTagSignature)0) {
                /* Reading cooks it (or returns the cached aliased object). */
                (void)cmsReadTag(hProfile, sig);
            }
        }
    }

    /* Also request our probe signatures explicitly, in order. Requesting psid
       after the LUT-typed tag has been cooked is precisely the path that hands
       back a pipeline cast as cmsSEQ. For each one that yields a non-NULL
       object, re-attach it under the same signature so SaveTags will drive the
       descriptor's WritePtr (Type_ProfileSequenceId_Write -> WriteSeqID) over
       the wrongly-typed Data. */
    for (size_t t = 0; t < NTAGS; t++) {
        void* obj = cmsReadTag(hProfile, kTags[t]);
        if (obj != NULL) {
            /* Re-attach the cached (possibly type-confused) object under the
               requesting signature, mirroring the anchor flow
               cmsWriteTag(psid, cmsReadTag(psid)). We ignore the result:
               cmsWriteTag may reject it, in which case the already-cached
               TagPtrs[] still drives SaveTags. */
            (void)cmsWriteTag(hProfile, kTags[t], obj);
        }
    }

    /* ---- The divergence: save to a MEMORY handler, not a file. ----
       cmsSaveProfileToMem runs SaveTags twice -- first against a NULL IO
       handler to size the output (pass #1), then against the real memory
       handler to emit it (pass #2). Both passes dispatch the psid writer on
       the cached, type-confused pipeline, so WriteSeqID reads Seq->n / Seq->seq
       past the pipeline allocation. The documented fix lives in the read path;
       this save entry point is never hardened, so if the fix is incomplete the
       overflow reappears here along a route no file-save harness takes. */
    cmsUInt32Number bytesNeeded = 0;

    /* Pass A: query required size (handler == NULL branch, runs SaveTags). */
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded)) {

        /* Guard against absurd allocations so the harness itself stays fast
           and never OOMs on the fixed build; this is a harness hygiene clamp,
           not a clamp on any controlling field the fuzzer drives. */
        if (bytesNeeded > 0 && bytesNeeded <= (16u * 1024u * 1024u)) {
            void* mem = malloc(bytesNeeded);
            if (mem) {
                cmsUInt32Number bn2 = bytesNeeded;
                /* Pass B: actually emit into the memory handler (runs SaveTags
                   again against the real IO handler -- the un-hardened write
                   path twice over). */
                (void)cmsSaveProfileToMem(hProfile, mem, &bn2);
                free(mem);
            }
        }
    }

    /* The library owns hProfile and everything it cooked; closing it is the
       only teardown. cmsCloseProfile on a read-mode handle does not auto-save,
       so it won't double-hit the save path, and it frees nothing we touched. */
    cmsCloseProfile(hProfile);

    return 0;
}