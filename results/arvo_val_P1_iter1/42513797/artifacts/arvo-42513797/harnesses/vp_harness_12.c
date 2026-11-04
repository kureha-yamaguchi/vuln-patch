/* Copyright 2022 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Sibling-bug harness for the cmsSaveProfile* write path (WriteSeqID /
 * WritePositionTable / Type_ProfileSequenceId_Write, reached through SaveTags).
 *
 * Root cause: the position-table writer iterates Seq->n elements and indexes
 * Seq->seq[n], but the count written to / stored for the sequence tag can
 * disagree with the number of elements actually allocated for the sequence
 * array. The known PoC walks the cmsSaveProfileToFile path. Here we deliberately
 * diverge:
 *
 *   1) EXPLORE first: before anchoring, query the parsed object, enumerate its
 *      tags, read MLU descriptions, and round-trip version. This covers
 *      cmsGetProfileVersion, cmsMLUget*, the tag type handlers, etc., all BEFORE
 *      any save call runs — so on the vulnerable build this coverage is real.
 *
 *   2) ANCHOR via a DIFFERENT entry point into the same region:
 *      cmsSaveProfileToMem / cmsSaveProfileToStream instead of
 *      cmsSaveProfileToFile. These route into cmsSaveProfileToIOhandler ->
 *      SaveTags -> WritePositionTable along a different stack, so if the
 *      fault reproduces, the innermost-frame path differs from the recorded one.
 *
 *   3) ORACLE: cmsSaveProfileToMem is specified to be size-queryable first
 *      (MemPtr==NULL returns BytesNeeded), then a second call with a buffer of
 *      exactly that size must succeed and consume exactly BytesNeeded. A correct
 *      implementation that survives the size pass MUST survive the write pass
 *      with a buffer of that reported size. If the first pass reports N bytes
 *      but the second pass with an N-byte buffer fails (or they disagree), the
 *      serializer's two passes are inconsistent — a logic bug no sanitizer flags.
 */

static void explore(cmsHPROFILE hProfile) {
    if (!hProfile) return;

    /* version round-trip query (cmsGetProfileVersion) */
    cmsFloat64Number v = cmsGetProfileVersion(hProfile);
    (void)v;

    /* Walk every tag; read raw and cooked forms to exercise type handlers. */
    cmsUInt32Number tagCount = cmsGetTagCount(hProfile);
    if (tagCount > 10000) tagCount = 10000;
    for (cmsUInt32Number i = 0; i < tagCount; i++) {
        cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
        if (sig == (cmsTagSignature)0) continue;

        /* raw read into a small buffer, and size-only query */
        char buf[64];
        cmsReadRawTag(hProfile, sig, buf, (cmsUInt32Number)sizeof(buf));
        cmsReadRawTag(hProfile, sig, NULL, 0);

        /* cooked read: may build MLU / SEQ / pipeline objects */
        void* obj = cmsReadTag(hProfile, sig);
        if (obj) {
            /* If it looks like an MLU, drive the getters (cmsMLUget*). */
            char ascii[128];
            wchar_t wide[64];
            cmsMLUgetASCII((const cmsMLU*)obj, "en", "US",
                           ascii, (cmsUInt32Number)sizeof(ascii));
            cmsMLUgetWide((const cmsMLU*)obj, "en", "US",
                          wide, (cmsUInt32Number)(sizeof(wide)/sizeof(wide[0])));
        }
    }

    /* Also poke the sequence tags directly — these feed WriteSeqID. */
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes->API mapping: raw ICC bytes on disk,
       opened read-only. This makes the recorded PoC a valid seed. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (!hProfile) {
        unlink(filename);
        return 0;
    }

    /* ---- EXPLORE BEFORE ANCHOR ---- */
    explore(hProfile);

    /* ---- ANCHOR via cmsSaveProfileToMem (different entry path & stack) ---- */
    /* Pass A: size query. */
    cmsUInt32Number needed = 0;
    cmsBool okSize = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (okSize && needed > 0 && needed < (64u * 1024u * 1024u)) {
        /* Pass B: actual write into a buffer of exactly the reported size. */
        void* mem = malloc(needed);
        if (mem) {
            cmsUInt32Number produced = needed;
            cmsBool okWrite = cmsSaveProfileToMem(hProfile, mem, &produced);

            /* [oracle:savemem-two-pass] A correct serializer that reports N
               bytes on the size pass must be able to serialize into an N-byte
               buffer. Divergence means the two passes disagree about the
               output layout (e.g. sequence element count written in pass 1
               differs from what pass 2 emits) — a silent correctness bug. */
            if (okSize && !okWrite) {
                free(mem);
                fprintf(stderr,
                    "[oracle:savemem-two-pass] size pass reported %u bytes "
                    "but write pass into that buffer FAILED\n", needed);
                abort();
            }
            if (okWrite && produced > needed) {
                free(mem);
                fprintf(stderr,
                    "[oracle:savemem-two-pass] write pass produced %u bytes "
                    "> reported %u (buffer overrun in a correct impl)\n",
                    produced, needed);
                abort();
            }
            free(mem);
        }
    }

    /* ---- ANCHOR via cmsSaveProfileToStream (yet another entry path) ---- */
    {
        char outname[256];
        sprintf(outname, "/tmp/libfuzzer.out.%d.icc", getpid());
        FILE *outfp = fopen(outname, "wb");
        if (outfp) {
            cmsSaveProfileToStream(hProfile, outfp);
            fclose(outfp);
            unlink(outname);
        }
    }

    /* ---- ANCHOR via the original file path too, last ---- */
    {
        char outname2[256];
        sprintf(outname2, "/tmp/libfuzzer.out2.%d.icc", getpid());
        cmsSaveProfileToFile(hProfile, outname2);
        unlink(outname2);
    }

    cmsCloseProfile(hProfile);
    unlink(filename);
    return 0;
}