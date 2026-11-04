#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H4: SaveTags raw-copy path.
 *
 * Root cause: when a tag has not been cooked in memory (TagPtrs[i] == NULL),
 * SaveTags performs a blind copy of the original on-disk block using
 * FileOrig->TagSizes[i] and FileOrig->TagOffsets[i] taken verbatim from the
 * parsed file header. It mallocs TagSize and seeks TagOffset on the source
 * IOhandler with no validation that [TagOffset, TagOffset+TagSize) lies inside
 * the source file. An oversized size or out-of-range offset produces an
 * over-read on the source IOhandler during save.
 *
 * Route (distinct from prior harnesses):
 *   - build a valid 'acsp' profile container in-harness with one directory
 *     entry whose size/offset fields are carved from the fuzz bytes;
 *   - cmsOpenProfileFromMem() so FileOrig->IOhandler != NULL (memory-based);
 *   - DO NOT read or modify any tag  -> TagPtrs stays NULL, TagLinked stays 0,
 *     forcing SaveTags down the blind-copy branch;
 *   - cmsSaveProfileToFile() (an entry point not exercised by earlier harnesses)
 *     drives cmsSaveProfileToIOhandler -> SaveTags -> raw copy.
 *
 * The fuzzer owns the tag size and offset fields fully (no clamping), so it can
 * drive an oversized TagSize / out-of-range TagOffset into the trusted read.
 */

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* We carve a handful of controlling fields from the front of the input and
     * treat the rest as the tag-data payload region. Minimum: enough bytes to
     * supply the control fields. */
    if (size < 16)
        return 0;

    /* Controlling fields carved explicitly from fuzz bytes (full range). */
    cmsTagSignature tagSig = (cmsTagSignature) get_be32(data + 0);
    uint32_t ctrlOffset    = get_be32(data + 4);   /* on-disk tag offset   */
    uint32_t ctrlSize      = get_be32(data + 8);   /* on-disk tag size     */
    uint32_t versionField  = get_be32(data + 12);  /* profile version word */

    const uint8_t *payload = data + 16;
    size_t payloadLen = size - 16;

    /* Build an ICC profile image:
     *   header: 128 bytes
     *   tag table: 4-byte count + one 12-byte entry (sig, offset, size)
     *   payload bytes follow.
     *
     * We keep the header 'acsp' magic so _cmsReadHeader accepts it, and splice
     * the fuzzer's offset/size fields straight into the directory entry so the
     * trusted blind-copy reads whatever the fuzzer asked for.
     */
    const uint32_t HEADER = 128;
    const uint32_t TAGCOUNT = 1;
    const uint32_t TABLE = 4 + 12 * TAGCOUNT;

    size_t profLen = HEADER + TABLE + payloadLen;
    if (profLen < HEADER + TABLE)
        return 0; /* overflow guard */

    uint8_t *prof = (uint8_t *) calloc(1, profLen);
    if (!prof)
        return 0;

    /* ---- ICC header (128 bytes) ---- */
    put_be32(prof + 0, (uint32_t) profLen);        /* profile size          */
    /* preferred CMM: leave 0 */
    put_be32(prof + 8, versionField);              /* version (fuzzed)      */
    /* device class / color space / pcs / date: leave as-is (0 is tolerated) */
    memcpy(prof + 36, "acsp", 4);                  /* magic signature       */
    /* platform, flags, manufacturer, model, attributes, rendering intent:
       leave zero. Illuminant etc. left zero. */

    /* ---- tag table ---- */
    uint8_t *tbl = prof + HEADER;
    put_be32(tbl + 0, TAGCOUNT);                   /* tag count             */

    uint8_t *ent = tbl + 4;
    put_be32(ent + 0, (uint32_t) tagSig);          /* tag signature (fuzzed)*/
    put_be32(ent + 4, ctrlOffset);                 /* tag offset  (fuzzed)  */
    put_be32(ent + 8, ctrlSize);                   /* tag size    (fuzzed)  */

    /* ---- payload (the bytes the directory entry may point into) ---- */
    if (payloadLen)
        memcpy(prof + HEADER + TABLE, payload, payloadLen);

    /* Open from memory: source IOhandler is a real (memory) handler, so
     * FileOrig->IOhandler != NULL and the raw-copy branch in SaveTags is
     * reachable. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(prof, (cmsUInt32Number) profLen);
    if (!hProfile) {
        free(prof);
        return 0;
    }

    /* Deliberately DO NOT cmsReadTag / cmsReadRawTag / cmsWriteTag here:
     * leaving the tag un-cooked keeps TagPtrs[i] == NULL so SaveTags takes the
     * blind-copy path using FileOrig->TagSizes/TagOffsets directly. */

    /* Save to a file -> cmsSaveProfileToFile -> cmsSaveProfileToIOhandler ->
     * SaveTags. This is the raw-copy save path for an unmodified disk/mem tag. */
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h4.%d.icc", (int) getpid());

    cmsSaveProfileToFile(hProfile, filename);

    cmsCloseProfile(hProfile);
    unlink(filename);
    free(prof);

    return 0;
}