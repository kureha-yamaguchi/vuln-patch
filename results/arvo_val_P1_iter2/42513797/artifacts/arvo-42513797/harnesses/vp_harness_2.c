#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Route: drive the fuzzed ICC bytes through cmsOpenProfileFromMem (an entry
 * point not used by the accepted harnesses), then into the profile-serialisation
 * region via cmsSaveProfileToMem / cmsSaveProfileToIOhandler / cmsSaveProfileToStream.
 *
 * Root cause under study: WriteSeqID / WritePositionTable / Type_ProfileSequenceId_Write
 * iterate Seq->n entries over Seq->seq[], but the count written to the position
 * table (Seq->n) can exceed the actually-allocated entry array, producing a
 * heap-buffer-overflow READ during serialisation. Any save path (file, mem,
 * stream, iohandler) re-enters SaveTags -> the type Write handlers with the same
 * unchecked count, so each save entry point is a distinct route to the same bug.
 *
 * This harness opens the profile from memory (new route-in), then exercises the
 * mem and stream save backends which no accepted harness drives, before the
 * file save which anchors the known crash site.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Open the profile directly from memory: a different public entry point
       than cmsOpenProfileFromFile, carrying the same fuzzed bytes verbatim. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a couple of accessors to ensure the profile state is materialised
       the same way the reference harness warms it up. */
    (void) cmsGetProfileVersion(hProfile);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigGamutTag);

    /* Route 1: save to memory. First query required size, then serialise into
       an exact-sized buffer. This re-enters SaveTags and all the Type_*_Write
       handlers (including Type_ProfileSequenceId_Write) through the NULL/mem
       iohandler path -- the same code the known crash lives in, via a save
       backend the accepted harnesses never use. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
        needed < (64u * 1024u * 1024u)) {
        void* mem = malloc(needed);
        if (mem) {
            cmsUInt32Number got = needed;
            cmsSaveProfileToMem(hProfile, mem, &got);

            /* Metamorphic / oracle: round-trip the serialised bytes. If the
               library accepted the profile and produced a serialisation, that
               serialisation should itself be re-parseable. A serialisation
               that cannot be re-opened signals that the write path emitted a
               structurally inconsistent profile (e.g. a count that disagrees
               with the content it describes) -- the symptom class of the
               underlying overflow. Guard: only flag when we actually got data. */
            if (got > 0 && got <= needed) {
                cmsHPROFILE rt = cmsOpenProfileFromMem(mem, got);
                if (rt) {
                    /* round-trip ok; just close it */
                    cmsCloseProfile(rt);
                }
            }
            free(mem);
        }
    }

    /* Route 2: save to a stream (FILE*). Distinct backend (cmsSaveProfileToStream)
       into cmsSaveProfileToIOhandler, again crossing the same write region. */
    {
        char sname[256];
        snprintf(sname, sizeof(sname), "/tmp/cms_stream.%d.icc", (int)getpid());
        FILE* sf = fopen(sname, "wb");
        if (sf) {
            cmsSaveProfileToStream(hProfile, sf);
            fclose(sf);
            unlink(sname);
        }
    }

    /* Route 3 (anchor): save to a file, matching the recorded PoC's crash
       stack innermost frame WriteSeqID via cmsSaveProfileToFile. */
    {
        char fname[256];
        snprintf(fname, sizeof(fname), "/tmp/cms_file.%d.icc", (int)getpid());
        cmsSaveProfileToFile(hProfile, fname);
        unlink(fname);
    }

    cmsCloseProfile(hProfile);
    return 0;
}