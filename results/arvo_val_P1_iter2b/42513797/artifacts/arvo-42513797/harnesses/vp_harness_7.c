#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>
#include "lcms2.h"

#include <stdio.h>
#include <string.h>

/*
 * Root cause under study: SaveTags() picks the write handler from the tag
 * descriptor (e.g. psid -> Type_ProfileSequenceId_Write), but the in-memory
 * object cached in TagPtrs[i] came from a read with a different type
 * (here a cmsPipeline from Type_LUT8_Read). The writer then treats the
 * object as a cmsSEQ and reads past it.
 *
 * New route: cmsMD5computeID() serializes the profile internally
 * (cmsSaveProfileToMem -> cmsSaveProfileToIOhandler -> SaveTags), so the
 * same type confusion is reached from the profile-ID computation path.
 * After that we enumerate and read every tag, which caches more objects of
 * possibly mismatched types, and re-serialize through several sinks.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d.icc", getpid());
  FILE *fp = fopen(filename, "wb");
  if (!fp) {
    return 0;
  }
  fwrite(data, size, 1, fp);
  fclose(fp);

  cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
  if (hProfile) {
    char tagBuffer[4];

    /* Same initial reads as the reference target: these populate the
       cached tag objects that the writers later reinterpret. */
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, NULL, 0);
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
    cmsReadTag(hProfile, cmsSigGamutTag);

    /* New route into SaveTags: profile ID computation serializes the
       whole profile into memory. */
    cmsMD5computeID(hProfile);

    /* Read every tag in the directory so that every cached object (and
       every potential type mismatch with its descriptor) is live. */
    cmsInt32Number nTags = cmsGetTagCount(hProfile);
    if (nTags > 0) {
      if (nTags > 128) nTags = 128;
      for (cmsInt32Number i = 0; i < nTags; i++) {
        cmsTagSignature sig = cmsGetTagSignature(hProfile, (cmsUInt32Number) i);
        if (sig == (cmsTagSignature) 0) continue;
        (void) cmsTagLinkedTo(hProfile, sig);
        if (cmsIsTag(hProfile, sig))
          (void) cmsReadTag(hProfile, sig);
      }
    }

    /* Serialize again with all tags cooked. */
    cmsMD5computeID(hProfile);

    /* Size-only pass through a NULL io handler vs. the memory sizing
       pass: both compute pass #1 over identical state and must agree. */
    cmsContext ctx = cmsGetProfileContextID(hProfile);
    cmsIOHANDLER *nullio = cmsOpenIOhandlerFromNULL(ctx);
    cmsUInt32Number szIo = 0;
    if (nullio) {
      szIo = cmsSaveProfileToIOhandler(hProfile, nullio);
      cmsCloseIOhandler(nullio);
    }

    cmsUInt32Number szMem = 0;
    cmsBool okMem = cmsSaveProfileToMem(hProfile, NULL, &szMem);

    if (szIo != 0 && okMem && szMem != 0 && szIo != szMem) {
      fprintf(stderr,
              "[oracle:save-size-mismatch] iohandler=%u mem=%u\n",
              (unsigned) szIo, (unsigned) szMem);
      abort();
    }

    if (okMem && szMem > 0 && szMem < (64u << 20)) {
      void *buf = malloc(szMem);
      if (buf) {
        cmsUInt32Number got = szMem;
        if (cmsSaveProfileToMem(hProfile, buf, &got)) {
          /* Round-trip: the serialized form must be loadable. */
          cmsHPROFILE h2 = cmsOpenProfileFromMem(buf, got);
          if (h2) {
            cmsMD5computeID(h2);
            cmsCloseProfile(h2);
          }
        }
        free(buf);
      }
    }

    cmsSaveProfileToFile(hProfile, "random.icc");

    cmsCloseProfile(hProfile);
  }

  unlink(filename);

  return 0;
}