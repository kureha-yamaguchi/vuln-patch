#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H2: WritePositionTable — reach it along the open-then-save route.
 *
 * The reference harness maps (data,size) -> an ICC profile parsed by
 * cmsOpenProfileFromFile, then re-serialized via cmsSaveProfileToFile.
 * We keep that exact mapping as the anchor (so the recorded PoC still
 * fires), and add exploration: an in-memory save path, which reaches
 * the same cmsSaveProfileToIOhandler -> SaveTags -> WritePositionTable
 * chain without touching the filesystem and lets mutations of the
 * count fields drive the position-table loop bound while the backing
 * array stays short.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  /* --- ANCHOR: byte-to-API mapping identical to the reference harness --- */
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(data, size, 1, fp);
  fclose(fp);

  cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
  if (hProfile) {
    char tagBuffer[4];

    /* Touch some tags to force the profile to be realized/parsed, same as ref. */
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, NULL, 0);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    cmsReadTag(hProfile, cmsSigGamutTag);

    /* --- ANCHOR: same save route as reference harness (file path). --- */
    cmsSaveProfileToFile(hProfile, "random.icc");

    /* --- EXPLORE: in-memory save path, parallel entry into
     * cmsSaveProfileToIOhandler -> SaveTags -> WritePositionTable.
     * Two-call idiom: first query size, then serialize into our buffer.
     * We own the buffer; the library does not retain it. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {
      void *mem = malloc(bytesNeeded);
      if (mem) {
        cmsSaveProfileToMem(hProfile, mem, &bytesNeeded);
        free(mem);
      }
    }

    cmsCloseProfile(hProfile);
  }

  unlink(filename);
  return 0;
}