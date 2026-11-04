#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H5: SaveTags raw-tag save path.
 *
 * Route: build an ICC profile in memory from the fuzz bytes, open it,
 * query a tag as RAW (cmsReadRawTag ... NULL,0) then read it into a buffer,
 * which sets TagSaveAsRaw[i] and TagSizes[i] on the in-memory profile.
 * Then save via cmsSaveProfileToStream (an entry point not yet exercised by
 * the set), whose SaveTags() blindly does io->Write(io, TagSizes[i], Data)
 * trusting a size field that originated from the fuzzed tag directory.
 *
 * The controlling field for this site is the tag-directory size entry: if it
 * is larger than the raw bytes buffered for the tag, the write over-reads.
 * We leave the whole directory (including size) under fuzzer control so the
 * mutator can grow/shrink it freely; the harness just supplies the fixed
 * header/magic scaffold so the library starts inside the ICC dialect.
 */

/* The set of tag signatures to probe as raw. Trying several widens coverage
   of which descriptor/type the aliased or oversized tag lands on. */
static const cmsTagSignature kTags[] = {
    cmsSigProfileSequenceIdTag,
    cmsSigProfileSequenceDescTag,
    cmsSigAToB0Tag,
    cmsSigBToA0Tag,
    cmsSigGreenColorantTag,
    cmsSigRedColorantTag,
    cmsSigGamutTag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigMediaWhitePointTag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag
};

static void u32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /*
     * Build the ICC container in the harness.
     *
     * Layout we assemble:
     *   [128 byte header]  - fixed magic/version scaffold, body spliced from fuzz
     *   [4 byte TagCount]
     *   [TagCount * 12 tag directory entries]  - sig/offset/size, fuzzer-owned
     *   [payload]  - remaining fuzz bytes (tag data region)
     *
     * We overlay the first 128 fuzz bytes onto the header so mutations drive
     * the header fields, but force the fields the library checks to take the
     * right branch: profile size, 'acsp' magic. We leave offsets/sizes in the
     * directory derived from fuzz bytes so the size field can exceed the real
     * bytes present -> the raw save over-read.
     */

    /* Decide a tag count from the first byte, bounded so the container stays
       small and fast, but still lets the fuzzer pick 0..31. */
    uint32_t tagCount = (data[0] & 0x1f);

    size_t headerLen = 128;
    size_t dirLen = 4 + (size_t)tagCount * 12;
    size_t payloadOff = headerLen + dirLen;

    /* Payload taken from the remaining fuzz bytes (if any). */
    size_t payloadLen = size; /* generous; may overlap header region bytes */

    size_t total = payloadOff + payloadLen;
    if (total < payloadOff) /* overflow guard */
        return 0;

    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf)
        return 0;

    /* Header: start by copying fuzz bytes so header fields are fuzz-driven. */
    size_t hcopy = size < headerLen ? size : headerLen;
    memcpy(buf, data, hcopy);

    /* Force the fields the open path requires. */
    u32be(buf + 0, (uint32_t)total);        /* profile size */
    memcpy(buf + 36, "acsp", 4);            /* magic 'acsp' */

    /* Tag directory: count then entries. */
    u32be(buf + headerLen, tagCount);

    /* Payload region after the directory: fill with fuzz bytes. */
    {
        size_t avail = total - payloadOff;
        size_t pc = size < avail ? size : avail;
        if (pc)
            memcpy(buf + payloadOff, data, pc);
    }

    /* Fill directory entries. We derive each from fuzz bytes but assign the
       signatures from our probe list so we land on real descriptors; the
       offset and (critically) size are fuzzer-controlled. */
    for (uint32_t i = 0; i < tagCount; i++) {
        uint8_t *e = buf + headerLen + 4 + (size_t)i * 12;

        cmsTagSignature sig = kTags[i % (sizeof(kTags) / sizeof(kTags[0]))];
        u32be(e + 0, (uint32_t)sig);

        /* offset: derive from fuzz bytes, biased into the payload region */
        uint32_t fo = 0, fs = 0;
        size_t base = headerLen + 4 + (size_t)i * 12;
        if (base + 8 <= size) {
            fo = ((uint32_t)data[base] << 24) | ((uint32_t)data[base + 1] << 16) |
                 ((uint32_t)data[base + 2] << 8) | ((uint32_t)data[base + 3]);
            fs = ((uint32_t)data[base + 4] << 24) | ((uint32_t)data[base + 5] << 16) |
                 ((uint32_t)data[base + 6] << 8) | ((uint32_t)data[base + 7]);
        } else {
            fo = (uint32_t)(payloadOff);
            fs = (uint32_t)(payloadLen);
        }

        /* Keep offset inside the buffer so the initial parse can read a type
           signature; leave the SIZE entirely under fuzzer control (do not
           clamp) so it can exceed the bytes that actually follow. */
        if (fo >= total)
            fo = (uint32_t)payloadOff;
        u32be(e + 4, fo);
        u32be(e + 8, fs);
    }

    cmsHPROFILE hProfile = cmsOpenProfileFromMem(buf, (cmsUInt32Number)total);
    if (hProfile) {
        /* For each probed tag: query as raw, then read raw into a heap buffer.
           Reading the raw bytes sets TagSaveAsRaw[i] and TagSizes[i] on the
           in-memory profile, feeding the raw-save branch of SaveTags. */
        for (uint32_t i = 0; i < (sizeof(kTags) / sizeof(kTags[0])); i++) {
            cmsTagSignature sig = kTags[i];

            cmsUInt32Number need = cmsReadRawTag(hProfile, sig, NULL, 0);
            if (need == 0)
                continue;

            /* Allocate what the library says it needs and read it in; this is
               the step that marks the tag as save-as-raw with a size that came
               from the (possibly oversized/aliased) directory entry. */
            cmsUInt32Number cap = need;
            if (cap > (cmsUInt32Number)(64 * 1024))
                cap = (cmsUInt32Number)(64 * 1024); /* keep per-input work small */
            void *tagbuf = malloc(cap ? cap : 1);
            if (tagbuf) {
                cmsReadRawTag(hProfile, sig, tagbuf, cap);
                free(tagbuf);
            }
        }

        /* New route: drive the save through cmsSaveProfileToStream, an entry
           point not yet exercised by the set. It funnels into
           cmsSaveProfileToIOhandler -> SaveTags -> the raw-save write path. */
        FILE *sink = tmpfile();
        if (sink) {
            cmsSaveProfileToStream(hProfile, sink);
            fclose(sink);
        }

        cmsCloseProfile(hProfile);
    }

    free(buf);
    return 0;
}