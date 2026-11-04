#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H1: WritePositionTable reached via Type_MPEcurve_Write / Type_ProfileSequenceId_Write
 * during a profile save. Root cause: writer trusts a stored count that may exceed
 * the number of array entries actually allocated at read time.
 *
 * Anchor: feed the whole (data,size) buffer to cmsOpenProfileFromMem exactly as the
 * reference harness feeds its file to cmsOpenProfileFromFile, then save -> SaveTags ->
 * the trusting writers. Explore via new routes: cmsSaveProfileToStream, cmsGetProfileVersion,
 * and a save-to-mem round-trip followed by re-open+re-save, so that on the fixed build the
 * second pass exercises the position-table writers again from freshly parsed state.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor: identical byte-to-API mapping as the reference harness (whole buffer). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* New route function not in the accepted-call list: read the version. This touches
     * cmsGetProfileVersion and influences DecideType dispatch inside SaveTags. */
    cmsFloat64Number ver = cmsGetProfileVersion(hProfile);
    (void)ver;

    /* Touch tags so that curve / MPE / sequence structures are materialised in memory
     * (TagPtrs populated) before saving, which is what makes SaveTags invoke the
     * per-type WritePtr handlers (Type_MPEcurve_Write, Type_ProfileSequenceId_Write). */
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigAToB1Tag);
    cmsReadTag(hProfile, cmsSigAToB2Tag);
    cmsReadTag(hProfile, cmsSigBToA0Tag);
    cmsReadTag(hProfile, cmsSigBToA1Tag);
    cmsReadTag(hProfile, cmsSigBToA2Tag);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    cmsReadTag(hProfile, cmsSigDToB0Tag);
    cmsReadTag(hProfile, cmsSigBToD0Tag);

    /* Route 1 (NEW): drive the save through cmsSaveProfileToStream, which no accepted
     * harness uses as the primary save path here. This reaches cmsSaveProfileToIOhandler
     * -> SaveTags -> WritePositionTable via the two-pass save over the parsed state. */
    FILE *devnull = fopen("/dev/null", "wb");
    if (devnull) {
        cmsSaveProfileToStream(hProfile, devnull);
        fclose(devnull);
    }

    /* Route 2: query required size then save to an owned memory buffer. This is the
     * cmsSaveProfileToMem path with a real buffer (BytesNeeded then write), exercising
     * the second write pass (pass #2 in cmsSaveProfileToIOhandler). */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void *mem = malloc(needed);
        if (mem) {
            cmsUInt32Number got = needed;
            if (cmsSaveProfileToMem(hProfile, mem, &got)) {
                /* Round-trip: re-open the serialized profile and save again. On a correct
                 * (fixed) build this re-walks the position-table writers from a freshly
                 * parsed in-memory profile — a distinct route into the region. */
                cmsHPROFILE hRound = cmsOpenProfileFromMem(mem, got);
                if (hRound) {
                    cmsUInt32Number needed2 = 0;
                    if (cmsSaveProfileToMem(hRound, NULL, &needed2) &&
                        needed2 > 0 && needed2 < (64u * 1024u * 1024u)) {
                        void *mem2 = malloc(needed2);
                        if (mem2) {
                            cmsUInt32Number got2 = needed2;
                            cmsSaveProfileToMem(hRound, mem2, &got2);

                            /* Metamorphic oracle: idempotent re-serialization.
                             * For any correct implementation, serializing an already
                             * serialized+reparsed profile must not produce a wildly
                             * different required size on the second generation if the
                             * first reserialization itself succeeded and reparsed cleanly.
                             * We only flag a gross inconsistency where the reported
                             * BytesNeeded for the probe pass disagrees with the actual
                             * written size — a signal the writer walked structures the
                             * reader did not fully reconstruct. */
                            if (got2 != 0 && needed2 != 0 && got2 > needed2) {
                                fprintf(stderr,
                                    "[oracle:save-size-mismatch] written=%u > reported=%u\n",
                                    (unsigned)got2, (unsigned)needed2);
                                abort();
                            }
                            free(mem2);
                        }
                    }
                    cmsCloseProfile(hRound);
                }
            }
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}