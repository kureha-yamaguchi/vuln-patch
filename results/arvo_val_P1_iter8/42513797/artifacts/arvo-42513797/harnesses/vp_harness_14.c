#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

static int g_init = 0;

static void silent_log(cmsContext id, cmsUInt32Number code, const char *txt) {
    (void)id; (void)code; (void)txt;
}

/* Walk a cmsSEQ, exercising the per-record Description MLU through the
   public cmsMLUget* APIs. This hits the SAME assumption SaveDescription
   makes (Seq->seq[n].Description is a valid MLU pointer) along a public
   route the accepted harness set does not take. */
static void probe_seq(cmsSEQ *seq) {
    if (!seq) return;

    cmsUInt32Number n = seq->n;

    /* Give libFuzzer the whole range: do not clamp n. Iterate over the
       declared count, which may exceed the actually-allocated seq[] array
       (that is exactly the root-cause divergence). Each record's
       Description MLU is dereferenced by the public MLU getters, mirroring
       what SaveDescription does internally. */
    for (cmsUInt32Number i = 0; i < n; i++) {
        cmsMLU *desc = seq->seq[i].Description;
        if (desc) {
            char ascii[64];
            wchar_t wide[64];
            cmsMLUgetASCII(desc, cmsNoLanguage, cmsNoCountry, ascii, sizeof(ascii));
            cmsMLUgetWide(desc, cmsNoLanguage, cmsNoCountry, wide,
                          (cmsUInt32Number)(sizeof(wide)));
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    if (!g_init) {
        cmsSetLogErrorHandler(silent_log);
        g_init = 1;
    }

    /* Anchor: open the fuzzed bytes as an in-memory ICC profile exactly the
       way the reference harness feeds them (no re-encoding, no length
       prefix). This keeps the recorded PoC a valid seed. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Force materialization of the sequence-description / sequence-id tags.
       cmsReadTag returns the parsed cmsSEQ* whose seq[].Description MLUs are
       the very objects SaveDescription later dereferences. Drive those MLUs
       through public getters BEFORE the save, so on a fixed build the whole
       harness runs and the fuzzer explores this new route. */
    cmsSEQ *seqDesc = (cmsSEQ *)cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    probe_seq(seqDesc);

    cmsSEQ *seqId = (cmsSEQ *)cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    probe_seq(seqId);

    /* Also touch a couple of raw reads to exercise the generic tag path the
       reference harness used, keeping the parsed state warm. */
    {
        char tagBuffer[4];
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, 4);
    }

    /* Re-enter the save path (cmsSaveProfileToIOhandler -> SaveTags ->
       Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID ->
       SaveDescription). Use the in-memory variant so we avoid temp files and
       keep execution fast. Sizing pass first (NULL buffer), then real write. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) &&
        bytesNeeded > 0 && bytesNeeded < (64u * 1024u * 1024u)) {
        void *mem = malloc(bytesNeeded);
        if (mem) {
            cmsSaveProfileToMem(hProfile, mem, &bytesNeeded);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}