#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Keep the reference harness's byte->filename mapping so the recorded PoC
// stays a valid seed. The anchor is the "label:" read that reaches
// GlobExpression via InterpretImageProperties. Before the anchor we open a
// NEW route into the same region: we drive the same bytes through the
// "caption:" coder and through Magick++ property setters, which also funnel
// attacker-controlled text into InterpretImageProperties -> GlobExpression
// along entry paths that ReadLABELImage does not take.

static bool validateFileName(const std::string &fileName)
{
  // Signature pattern that most likely causes a timeout; keep it so the
  // seed still passes the gate as in the reference harness.
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  // Mirror encoder_utils.cc bounds handling.
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char *>(Data), Size);

  if (validateFileName(fileName) == false)
    return 0;

  // ---- NEW ROUTE 1: "caption:" coder ------------------------------------
  // The caption coder also calls InterpretImageProperties on the filename
  // text, reaching GlobExpression through a different ReadXXXImage entry
  // than the label coder. Drive the fuzzed bytes through it first so that on
  // a fixed build this whole path is exercised.
  try {
    Magick::Image capImage;
    capImage.read("caption:" + fileName);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  // ---- NEW ROUTE 2: property interpretation via Magick++ setters --------
  // Set a label artifact / attribute from the fuzzed bytes, then force
  // property interpretation by rendering/annotating. These Magick++ entry
  // points (attribute, artifact, label) are not touched by the accepted
  // label-read harness and route the same text into InterpretImageProperties
  // and thereby into GlobExpression.
  try {
    Magick::Image propImage("1x1", "white");
    // Store the fuzzed text as a label property; reading it back forces the
    // library to interpret embedded formatting, exercising the property
    // expansion machinery that calls GlobExpression.
    propImage.attribute("label", fileName);
    (void) propImage.attribute("label");
    propImage.artifact("comment", fileName);
    (void) propImage.artifact("comment");
    // comment() goes through property interpretation of embedded text.
    propImage.comment(fileName);
    (void) propImage.comment();
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  // ---- ANCHOR: the recorded-PoC route -----------------------------------
  // Keep the exact bytes->filename mapping the PoC was shaped for so the
  // seed reproduces the known GlobExpression/__tolower_l path. On a fixed
  // build this runs after the new routes above.
  try {
    Magick::Image image;
    image.read("label:" + fileName);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"