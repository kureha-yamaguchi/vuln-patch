/* Copyright 2024 LLC
Licensed under the Apache License, Version 2.0 (the "License");
Sibling-bug harness for the lcms2 WriteSeqID / WritePositionTable heap overflow.

ROOT CAUSE (from crash report):
  Type_ProfileSequenceId_Write writes a position table of Seq->n entries,
  calling WriteSeqID for each index n. WriteSeqID reads Seq->seq[n], but
  Seq->n (the declared count) and the actually-allocated seq[] array can be
  inconsistent for a crafted profile. The whole save path
  (cmsSaveProfileToFile / ToMem / ToStream -> cmsSaveProfileToIOhandler ->
  SaveTags -> type Write handlers) is never driven by the stock fuzz target,
  which only *reads* tags. A sibling bug is any save-path mismatch of this
  kind reached through the public save API.

STRATEGY:
  Anchor: write (data,size) to a file exactly as the reference harness does,
  open it as an ICC profile. Then EXPLORE the under-fuzzed WRITE path by
  forcing the parsed profile back out through every public save entry point
  (ToFile, ToMem two-phase, ToStream), which is what reaches
  cmsSaveProfileToIOhandler -> SaveTags -> Type_ProfileSequenceId_Write ->
  WritePositionTable -> WriteSeqID. We also touch a couple of tags first so
  that lazily-parsed tag structures (including profile-sequence ones) are
  materialised before the save re-serialises them.
*/

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* Force the profile to materialise tags that feed the write handlers,
   especially the profile-sequence tags whose Write path holds the bug. */
static void touch_tags(cmsHPROFILE h) {
    static const cmsTagSignature sigs[] = {
        cmsSigProfileSequenceIdTag,
        cmsSigProfileSequenceDescTag,
        cmsSigAToB0Tag,
        cmsSigBToA0Tag,
        cmsSigGamutTag,
        cmsSigProfileDescriptionTag,
        cmsSigCopyrightTag,
        cmsSigRedColorantTag,
        cmsSigGreenColorantTag,
        cmsSigBlueColorantTag,
        cmsSigMediaWhitePointTag,
        cmsSigNamedColor2Tag,
        cmsSigDToB0Tag,
        cmsSigBToD0Tag,
    };
    size_t i;
    for (i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        /* May return NULL for absent/unsupported tags; that is fine. */
        (void) cmsReadTag(h, sigs[i]);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (fwrite(data, 1, size, fp) != size) {
        fclose(fp);
        unlink(filename);
        return 0;
    }
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (hProfile) {
        /* Mirror the reference harness's raw/tag reads so parsed state matches
           the shape the recorded PoC was built for. */
        char tagBuffer[4];
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, NULL, 0);
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);

        /* Materialise lazily-parsed tags so the WRITE handlers re-serialise
           real in-memory structures (the overflow is in a write handler). */
        touch_tags(hProfile);

        /* EXPLORE 1: save to a file. This is the exact crash path:
           cmsSaveProfileToFile -> cmsSaveProfileToIOhandler -> SaveTags ->
           Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID. */
        char outname[256];
        sprintf(outname, "/tmp/libfuzzer.%d.out.icc", (int) getpid());
        cmsSaveProfileToFile(hProfile, outname);
        unlink(outname);

        /* EXPLORE 2: save to memory. cmsSaveProfileToMem runs the same
           SaveTags machinery; first call sizes, second call serialises.
           A sibling overflow can surface in either pass. */
        cmsUInt32Number bytesNeeded = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) &&
            bytesNeeded > 0 && bytesNeeded < (64u * 1024u * 1024u)) {
            void *mem = malloc(bytesNeeded);
            if (mem) {
                cmsUInt32Number got = bytesNeeded;
                cmsSaveProfileToMem(hProfile, mem, &got);
                free(mem);
            }
        }

        /* EXPLORE 3: save to a stream (another public route into
           cmsSaveProfileToIOhandler). */
        FILE *sfp = fopen("/dev/null", "wb");
        if (sfp) {
            cmsSaveProfileToStream(hProfile, sfp);
            fclose(sfp);
        }

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}