#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <string>

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

static void freeStringList(char **list, size_t n)
{
  if (list == (char **) NULL)
    return;
  for (size_t i = 0; i < n; i++)
    if (list[i] != (char *) NULL)
      list[i] = MagickCore::DestroyString(list[i]);
  MagickCore::RelinquishMagickMemory(list);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  // 1) Anchor: identical bytes-to-API mapping as the reference harness.
  fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);

  if (Size > MagickPathExtent)
    return 0;
  std::string text(reinterpret_cast<const char *>(Data), Size);
  if (!validateFileName(text))
    return 0;
  // NUL-terminated copy (truncated at first embedded NUL by C APIs).
  const char *s = text.c_str();

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  // 2) Drive InterpretImageProperties directly with an image that carries
  //    properties/artifacts/options whose keys contain non-ASCII bytes, so
  //    that %[*glob] / %[pattern] wildcard matching iterates over them.
  {
    MagickCore::ImageInfo *info = MagickCore::AcquireImageInfo();
    MagickCore::Image *image = MagickCore::AcquireImage(info, exception);
    if (image != (MagickCore::Image *) NULL)
    {
      (void) MagickCore::SetImageExtent(image, 1, 1, exception);
      (void) MagickCore::SetImageBackgroundColor(image, exception);
      (void) MagickCore::SetImageProperty(image, "comment", "c", exception);
      (void) MagickCore::SetImageProperty(image, "label", "l", exception);
      (void) MagickCore::SetImageProperty(image, "x\xf7\x91\x8e\xa7y", "v",
        exception);
      (void) MagickCore::SetImageArtifact(image, "a\xc3\xa9\xff", "w");
      (void) MagickCore::SetImageOption(info, "o\xf4\x90\x80\x80", "z");

      char *r = MagickCore::InterpretImageProperties(info, image, s,
        exception);
      if (r != (char *) NULL)
        r = MagickCore::DestroyString(r);
      image = MagickCore::DestroyImage(image);
    }
    // No image supplied: InterpretImageProperties builds its own.
    char *r2 = MagickCore::InterpretImageProperties(info,
      (MagickCore::Image *) NULL, s, exception);
    if (r2 != (char *) NULL)
      r2 = MagickCore::DestroyString(r2);
    info = MagickCore::DestroyImageInfo(info);
  }

  // 3) Direct GlobExpression: split input into expression / pattern,
  //    exercise both case modes (case_insensitive drives tolower).
  {
    size_t half = Size / 2;
    std::string expr(text.c_str(), strnlen(text.c_str(), half));
    std::string pat(s + strnlen(s, Size) == s + Size && half < Size ?
      text.substr(half).c_str() : s);
    (void) MagickCore::GlobExpression(expr.c_str(), pat.c_str(),
      MagickCore::MagickTrue);
    (void) MagickCore::GlobExpression(expr.c_str(), pat.c_str(),
      MagickCore::MagickFalse);
    // Whole input as pattern against itself and against plain names.
    (void) MagickCore::GlobExpression(s, s, MagickCore::MagickTrue);
    (void) MagickCore::GlobExpression("label", s, MagickCore::MagickTrue);
    (void) MagickCore::GlobExpression(s, "*", MagickCore::MagickTrue);
  }

  // 4) Route-in callers of GlobExpression using the fuzzed text as pattern.
  {
    size_t n = 0;
    char **coders = MagickCore::GetCoderList(s, &n, exception);
    freeStringList(coders, n);
    n = 0;
    char **colors = MagickCore::GetColorList(s, &n, exception);
    freeStringList(colors, n);
  }

  exception = MagickCore::DestroyExceptionInfo(exception);
  return 0;
}