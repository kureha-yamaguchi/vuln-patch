#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H1: SaveTags type-confusion via aliased tag directory entries.
 *
 * Root cause: cmsReadTag returns a cached cooked object (TagPtrs[n]) without
 * verifying the object's type matches what the requesting signature supports.
 * Two directory entries sharing the same offset create a TagLinked alias in
 * _cmsReadHeader; reading the alias cooks one type but returns it under the
 * other signature. SaveTags then picks the writer from the alias signature's
 * descriptor and casts the wrongly-typed object, over-reading.
 *
 * Variant: the aliased destination tag is a *text/desc/XYZ* tag (not psid),
 * exercising Type_Text_Description_Write / Type_MLU_Write / Type_XYZ_Write and
 * the DecideType callbacks on a type-confused object. New route into the region.
 *
 * Route (never re-feed library-owned pointers back into cmsWriteTag for the
 * same sig -> avoids the UAF the earlier harness hit):
 *   cmsOpenProfileFromMem(data,size)
 *   cmsReadTag on every tag in cmsGetTagSignature order (cooks the body first)
 *   cmsSaveProfileToMem (two-pass: NULL then real buffer)
 *
 * We build the ICC container ourselves (fixed magic/version header) and splice
 * fuzz bytes into the directory entries / body so the fuzzer starts inside the
 * right dialect. The anchor PoC still maps byte-for-byte: if the input already
 * looks like an ICC profile (has 'acsp' at offset 36) we pass it through
 * unchanged; otherwise we synthesize a container around the fuzz bytes.
 */

static void errlog(cmsContext id, cmsUInt32Number code, const char *text)
{
    (void)id; (void)code; (void)text;
}

static void init_once(void)
{
    static int done = 0;
    if (!done) {
        cmsSetLogErrorHandler(errlog);
        done = 1;
    }
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

/* Drive all cooked tags, then save twice via the mem path. */
static void exercise(const uint8_t *buf, size_t len)
{
    cmsHPROFILE h = cmsOpenProfileFromMem((const void *)buf, (cmsUInt32Number)len);
    if (!h) return;

    cmsUInt32Number n = cmsGetTagCount(h);
    if (n > 256) n = 256;

    /* Cook every tag in directory order. This forces the aliased body to be
     * cooked under whichever signature appears first, caching a possibly
     * type-confused object under the sibling signature. We only READ; we never
     * hand library-owned pointers back into cmsWriteTag. */
    for (cmsUInt32Number i = 0; i < n; i++) {
        cmsTagSignature sig = cmsGetTagSignature(h, i);
        if (sig == (cmsTagSignature)0) continue;
        (void)cmsReadTag(h, sig);
    }

    /* Now drive the save path: SaveTags -> writer picked from each tag's
     * descriptor, casting the cached (possibly wrong-typed) object. The mem
     * path runs SaveTags twice (NULL handler sizing pass, then real buffer). */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(h, NULL, &needed) && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void *mem = malloc(needed);
        if (mem) {
            cmsUInt32Number got = needed;
            cmsSaveProfileToMem(h, mem, &got);
            free(mem);
        }
    }

    cmsCloseProfile(h);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size == 0) return 0;

    /* Anchor: if this already looks like an ICC profile ('acsp' at offset 36),
     * feed it through unchanged so the recorded PoC maps byte-for-byte. */
    if (size >= 40 &&
        data[36] == 'a' && data[37] == 'c' && data[38] == 's' && data[39] == 'p') {
        exercise(data, size);
        return 0;
    }

    /* Explore: synthesize an ICC container with two directory entries that
     * share the SAME offset (aliasing), where the destination signature's type
     * differs from the body type. The fuzzer owns the signatures, the body and
     * the version field. */

    if (size < 24) return 0;

    const size_t HEADER = 128;
    const size_t COUNT = 2;
    const size_t DIR = 4 + COUNT * 12; /* tag count u32 + 2 entries */

    /* Body carved from the fuzz payload. Keep it modest so execution is fast. */
    size_t body_src = 20;              /* first 20 bytes drive header fields */
    size_t body_len = size - body_src;
    if (body_len < 4) return 0;
    if (body_len > 4096) body_len = 4096;

    /* The shared-offset body starts right after header + directory. */
    size_t body_off = HEADER + DIR;
    /* pad body_off to 4-byte alignment */
    body_off = (body_off + 3) & ~((size_t)3);

    size_t total = body_off + body_len;
    /* Align total up to 4 bytes. */
    total = (total + 3) & ~((size_t)3);

    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return 0;

    /* --- ICC header --- */
    put32(buf + 0, (uint32_t)total);          /* profile size */
    memcpy(buf + 4, "lcms", 4);               /* preferred CMM */
    /* version: fuzzer owns it (affects DecideType paths) */
    buf[8]  = data[0];                         /* major */
    buf[9]  = data[1];
    buf[10] = 0; buf[11] = 0;
    memcpy(buf + 12, "mntr", 4);              /* device class */
    memcpy(buf + 16, "RGB ", 4);              /* color space */
    memcpy(buf + 20, "XYZ ", 4);              /* PCS */
    /* date/time 12 bytes at 24..35 -> leave zero */
    memcpy(buf + 36, "acsp", 4);              /* signature (magic) */
    /* platform/flags/etc left zero; rendering intent etc left zero */

    /* --- tag directory --- */
    put32(buf + HEADER, (uint32_t)COUNT);     /* tag count */

    uint8_t *e0 = buf + HEADER + 4;           /* entry 0 */
    uint8_t *e1 = buf + HEADER + 4 + 12;      /* entry 1 */

    /* Entry 0: signature carved from fuzz bytes (the "body-owning" tag,
     * typically a LUT / AToB signature that cooks a cmsPipeline). */
    memcpy(e0 + 0, data + 2, 4);              /* tag signature (fuzzer-owned) */
    put32(e0 + 4, (uint32_t)body_off);        /* offset */
    put32(e0 + 8, (uint32_t)body_len);        /* size */

    /* Entry 1: a DIFFERENT signature sharing the SAME offset/size -> alias.
     * The fuzzer owns this signature too; natural mutations will try desc,
     * cprt, wtpt, rXYZ, psid, etc. — each exercising a different writer /
     * DecideType over the cached, possibly wrong-typed object. */
    memcpy(e1 + 0, data + 6, 4);              /* alias tag signature (fuzzer-owned) */
    put32(e1 + 4, (uint32_t)body_off);        /* SAME offset -> link */
    put32(e1 + 8, (uint32_t)body_len);        /* SAME size */

    /* --- body (type signature + payload) carved from fuzz bytes ---
     * First 4 body bytes become the type signature (e.g. 'mft1', 'desc',
     * 'XYZ ', 'mluc', 'mpet', 'mAB ' ...), the rest the type-specific data. */
    memcpy(buf + body_off, data + body_src, body_len);

    exercise(buf, total);

    free(buf);
    return 0;
}