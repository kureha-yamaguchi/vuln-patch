#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H3: Type_MPEcurve_Write route.
 *
 * Root cause under test: cmsReadTag returns a cached in-memory object without
 * verifying that the object's actual type matches a type the requested tag
 * signature supports. When the profile is later saved, SaveTags selects the
 * writer from the tag descriptor and casts the cached object to the expected
 * type, over-reading a differently-typed allocation.
 *
 * This harness drives the input through a DIFFERENT writer than the recorded
 * PoC (Type_ProfileSequenceId_Write). We cook multiProcessElement / AToB style
 * tags (DToB0/AToB0) whose writers reach WritePositionTable via
 * Type_MPEcurve_Write, then re-attach and save to an in-memory handler.
 *
 * The container header is emitted by the harness so the fuzzer starts inside
 * the ICC dialect; the fuzzer owns the tag-directory fields, the body type
 * signature and the element-count fields that control the over-read.
 */

static int g_init = 0;

/* Build a minimal ICC container around attacker-controlled bytes.
 * Layout:
 *   [0..127]   128-byte header (magic 'acsp' at offset 36)
 *   [128..131] tag count (big-endian)
 *   then for each tag: sig(4) offset(4) size(4)
 *   then tag bodies.
 *
 * We carve the tag directory and bodies from the fuzz input so the fuzzer can
 * create aliasing entries (equal offsets) and mistyped bodies freely.
 */

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init) {
        g_init = 1;
    }

    if (size == 0)
        return 0;

    /* Carve a control byte for the number of synthetic directory entries and
     * which tag signatures we exercise. Keep the rest as the raw ICC payload. */

    /* First byte: number of extra directory entries (0..3). */
    uint32_t extra = data[0] & 0x3u;

    const uint8_t *payload = data + 1;
    size_t payload_size = size - 1;
    if (payload_size == 0)
        return 0;

    /* Tag signatures that reach the MPE / AToB writers (the H3 route),
     * plus the psid anchor so the recorded PoC still hits its site. */
    static const cmsTagSignature sigs[] = {
        cmsSigDToB0Tag,
        cmsSigAToB0Tag,
        cmsSigBToA0Tag,
        cmsSigDToB1Tag
    };
    const int nsigs = (int)(sizeof(sigs) / sizeof(sigs[0]));

    /* Compose an ICC container:
     *   header(128) + tagcount(4) + extra entries + payload-as-bodies
     * We splice the raw payload as the body area and point directory entries
     * into it at offsets carved from the payload, letting the fuzzer create
     * aliasing (equal-offset) entries into mistyped bodies. */

    uint32_t tagcount = extra;
    size_t dir_bytes = (size_t)tagcount * 12u;
    size_t body_off = 128u + 4u + dir_bytes;
    size_t total = body_off + payload_size;

    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf)
        return 0;
    memset(buf, 0, body_off);

    /* --- Header --- */
    put_be32(buf + 0, (uint32_t)total);         /* profile size */
    /* 'acsp' magic at offset 36 */
    buf[36] = 'a'; buf[37] = 'c'; buf[38] = 's'; buf[39] = 'p';
    /* profile version at offset 8: use 0x04300000 (v4) */
    put_be32(buf + 8, 0x04300000u);
    /* device class / color space left as carved-from-payload zeros is fine;
     * put some plausible values to pass loose checks. */
    buf[12]='m';buf[13]='n';buf[14]='t';buf[15]='r';  /* 'mntr' */
    buf[16]='R';buf[17]='G';buf[18]='B';buf[19]=' ';  /* 'RGB ' */
    buf[20]='X';buf[21]='Y';buf[22]='Z';buf[23]=' ';  /* PCS 'XYZ ' */

    /* --- Tag count --- */
    put_be32(buf + 128, tagcount);

    /* --- Directory entries --- */
    for (uint32_t i = 0; i < tagcount; i++) {
        uint8_t *e = buf + 132 + (size_t)i * 12u;

        /* Choose signature from the fuzz input where available. */
        uint8_t sel = (uint8_t)((payload_size > i) ? payload[i] : 0);
        cmsTagSignature sig = sigs[sel % nsigs];

        /* Offset into body area. Let the fuzzer pick it (mod payload size)
         * so two entries can collapse onto the same offset -> aliasing. */
        uint32_t off_sel = 0;
        if (payload_size >= (size_t)(i + 1) * 2) {
            off_sel = payload[(size_t)i * 2] ;
        }
        uint32_t body_rel = (payload_size > 0) ? (off_sel % (uint32_t)payload_size) : 0;
        uint32_t off = (uint32_t)(body_off + body_rel);

        /* Size: remaining from that offset. */
        uint32_t sz = (uint32_t)(payload_size - body_rel);

        put_be32(e + 0, (uint32_t)sig);
        put_be32(e + 4, off);
        put_be32(e + 8, sz);
    }

    /* --- Body: raw payload (owned by fuzzer) --- */
    memcpy(buf + body_off, payload, payload_size);

    /* Open the synthesized profile in read mode. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(buf, (cmsUInt32Number)total);
    if (!hProfile) {
        free(buf);
        return 0;
    }

    /* Cook the MPE / AToB tags first so cmsReadTag's cached path is taken
     * for any aliased siblings. This drives Type_MPEcurve_Write /
     * WritePositionTable at save time along a route distinct from the psid
     * anchor. */
    void *t0 = cmsReadTag(hProfile, cmsSigDToB0Tag);
    void *t1 = cmsReadTag(hProfile, cmsSigAToB0Tag);
    void *t2 = cmsReadTag(hProfile, cmsSigBToA0Tag);
    void *t3 = cmsReadTag(hProfile, cmsSigDToB1Tag);

    /* Also cook the psid anchor so the recorded PoC still reaches its site. */
    void *tp = cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /* Re-attach a cooked tag to exercise the cached-then-save pattern.
     * cmsWriteTag re-stores the cached object under the signature; if it is
     * a type-confused alias, the subsequent save over-reads. We do not free
     * these pointers: they are owned by the profile. */
    if (t0) cmsWriteTag(hProfile, cmsSigDToB0Tag, t0);
    if (t1) cmsWriteTag(hProfile, cmsSigAToB0Tag, t1);

    (void)t2; (void)t3; (void)tp;

    /* Save to an in-memory handler (no FILE*, no ownership pitfalls).
     * This runs SaveTags, reaching Type_MPEcurve_Write / WritePositionTable. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
        void *mem = malloc(needed);
        if (mem) {
            cmsSaveProfileToMem(hProfile, mem, &needed);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    free(buf);
    return 0;
}