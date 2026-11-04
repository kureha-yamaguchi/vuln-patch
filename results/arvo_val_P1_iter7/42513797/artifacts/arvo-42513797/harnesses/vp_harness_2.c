#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H2: WriteSeqID reached via cmsSaveProfileToMem instead of cmsSaveProfileToFile.
 *
 * Root cause: cmsReadTag returns a cached (cooked) tag object without checking
 * that the object's type matches the requested signature's descriptor. When
 * two directory entries alias the same offset, a tag read as (e.g.) LUT8 can be
 * served under a signature (psid) whose writer casts it to cmsSEQ, so
 * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID over-reads.
 *
 * The fix (if any) belongs in cmsReadTag; the save path is never hardened.
 * cmsSaveProfileToMem runs SaveTags twice (NULL handler sizing pass, then a
 * real memory handler), so it exercises the same un-hardened write path through
 * a different top-level entry point than the PoC's cmsSaveProfileToFile.
 *
 * Byte-to-API mapping is kept identical to the reference harness: the entire
 * (data,size) buffer is written to a temp file and opened with
 * cmsOpenProfileFromFile(..., "r"); no prefix is consumed, no re-encoding.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  /* Keep the reference harness's exact byte-to-API mapping: whole buffer -> file. */
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(data, size, 1, fp);
  fclose(fp);

  cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
  if (hProfile) {

    /* Cook tags the same way the reference harness does: a couple of raw reads
     * followed by a cooked read. This primes TagPtrs[] so that aliased entries
     * share the same in-memory (possibly type-confused) object. */
    char tagBuffer[4];
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, NULL, 0);
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
    cmsReadTag(hProfile, cmsSigGamutTag);

    /* Explicitly cook the profile-sequence-id tag so its cached (possibly
     * type-confused) object is the one SaveTags later casts to cmsSEQ. This is
     * the object WriteSeqID reads Seq->n / Seq->seq from. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /* Also cook neighbouring aliasing candidates so a mutated directory that
     * links psid to any of them still reaches the confused writer. */
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigAToB1Tag);
    cmsReadTag(hProfile, cmsSigAToB2Tag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

    /* H2 divergence: drive the same cooked state into cmsSaveProfileToMem
     * (sizing pass + real handler = SaveTags twice) instead of the PoC's
     * cmsSaveProfileToFile. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {
      void *mem = malloc(bytesNeeded);
      if (mem) {
        cmsUInt32Number cap = bytesNeeded;
        cmsSaveProfileToMem(hProfile, mem, &cap);
        free(mem);
      }
    }

    cmsCloseProfile(hProfile);
  }

  unlink(filename);
  return 0;
}