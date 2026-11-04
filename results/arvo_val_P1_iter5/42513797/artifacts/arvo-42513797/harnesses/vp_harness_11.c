#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* cmsOpenIOhandlerFromMem / cmsCloseIOhandler are declared in lcms2_plugin.h,
   but lcms2.h declares cmsOpenIOhandlerFromMem and cmsCloseIOhandler as well
   for the public IO API. Declare them defensively in case the public header
   doesn't expose cmsOpenIOhandlerFromMem. */
extern cmsIOHANDLER* CMSEXPORT cmsOpenIOhandlerFromMem(cmsContext ContextID,
                                                       void *Buffer,
                                                       cmsUInt32Number size,
                                                       const char* AccessMode);
extern cmsBool CMSEXPORT cmsCloseIOhandler(cmsIOHANDLER* io);

static void ensure_init(void) {
    static int done = 0;
    if (!done) {
        cmsSetLogErrorHandler(NULL);
        done = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 128)
        return 0;

    /* Anchor: keep the reference harness's byte->API mapping. The PoC is an
       ICC profile blob; feed (data, size) verbatim to cmsOpenProfileFromMem. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch tags so their in-memory structures are materialised, mirroring the
       reference harness enough to populate state, but don't go generic. */
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

    /* --- First pass: ask the library how big the serialised profile is.
       This runs pass #1 only internally (io==NULL path inside the Mem save),
       and gives us a reference count for the metamorphic oracle. --- */
    cmsUInt32Number needed = 0;
    cmsBool okSize = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (!okSize || needed == 0 || needed > (64u * 1024u * 1024u)) {
        cmsCloseProfile(hProfile);
        return 0;
    }

    /* --- NEW ROUTE: build our own in-memory write IOhandler and call
       cmsSaveProfileToIOhandler directly with a non-NULL io, forcing both
       passes including SetLinks and the pass #2 writers. No accepted harness
       does this; it is the H6 variant. --- */
    cmsContext ctx = cmsGetProfileContextID(hProfile);

    /* Give the handler a generous buffer so pass #2 actually writes. */
    cmsUInt32Number bufSize = needed + 4096u;
    void *outBuf = malloc(bufSize);
    if (!outBuf) {
        cmsCloseProfile(hProfile);
        return 0;
    }
    memset(outBuf, 0, bufSize);

    cmsIOHANDLER *io = cmsOpenIOhandlerFromMem(ctx, outBuf, bufSize, "w");
    if (!io) {
        free(outBuf);
        cmsCloseProfile(hProfile);
        return 0;
    }

    /* This is the anchored call for H6: two-pass save through a real io.
       On the vulnerable build the unchecked cmsSEQ->n walk occurs here in
       WriteSeqID via SaveTags -> Type_ProfileSequenceId_Write; on the fixed
       build this returns and the oracle below runs. */
    cmsUInt32Number used = cmsSaveProfileToIOhandler(hProfile, io);

    /* Close the handler (library-owned once opened by us; we must close it,
       the profile does not own it). */
    cmsCloseIOhandler(io);

    /* --- Metamorphic oracle: the size reported by the NULL-io sizing pass
       (cmsSaveProfileToMem pass #1) must equal the bytes consumed by the
       explicit two-pass IOhandler save for the SAME unmodified profile. Any
       correct implementation computes offsets in pass #1 and then writes
       exactly that many bytes in pass #2. A disagreement means the two passes
       diverged over the trusted-count structures (e.g. one pass walked a
       different number of seq[] entries than the other), which is exactly the
       root-cause class even if ASan didn't fire. --- */
    if (used != 0 && used != needed) {
        fprintf(stderr,
                "[oracle:save-size-mismatch] sizing pass reported %u bytes "
                "but two-pass IOhandler save wrote %u bytes\n",
                (unsigned)needed, (unsigned)used);
        abort();
    }

    free(outBuf);
    cmsCloseProfile(hProfile);
    return 0;
}