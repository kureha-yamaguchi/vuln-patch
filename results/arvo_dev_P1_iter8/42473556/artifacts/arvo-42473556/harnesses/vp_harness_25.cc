#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <MagickCore/MagickCore.h>

using namespace MagickCore;

/* Custom-stream state: a simple in-memory cursor over the fuzz blob. */
typedef struct FuzzStream
{
  const unsigned char *data;
  size_t length;
  size_t offset;
} FuzzStream;

static ssize_t FuzzStreamReader(unsigned char *buffer,const size_t length,
  void *context)
{
  FuzzStream *s = (FuzzStream *) context;
  if (s == (FuzzStream *) NULL)
    return(-1);
  size_t remaining = (s->offset < s->length) ? (s->length - s->offset) : 0;
  size_t count = (length < remaining) ? length : remaining;
  if (count != 0)
    memcpy(buffer,s->data+s->offset,count);
  s->offset += count;
  return((ssize_t) count);
}

static MagickOffsetType FuzzStreamSeeker(const MagickOffsetType offset,
  const int whence,void *context)
{
  FuzzStream *s = (FuzzStream *) context;
  if (s == (FuzzStream *) NULL)
    return(-1);
  MagickOffsetType base;
  switch (whence)
  {
    case SEEK_SET: base = 0; break;
    case SEEK_CUR: base = (MagickOffsetType) s->offset; break;
    case SEEK_END: base = (MagickOffsetType) s->length; break;
    default: return(-1);
  }
  MagickOffsetType target = base + offset;
  if (target < 0)
    return(-1);
  s->offset = (size_t) target;
  return((MagickOffsetType) s->offset);
}

static MagickOffsetType FuzzStreamTeller(void *context)
{
  FuzzStream *s = (FuzzStream *) context;
  if (s == (FuzzStream *) NULL)
    return(-1);
  return((MagickOffsetType) s->offset);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static bool initialized = false;
  if (!initialized)
  {
    MagickCoreGenesis("fuzz", MagickFalse);
    initialized = true;
  }

  /* Need at least the crop geometry fields plus some payload. */
  if (size < 8)
    return 0;

  /* Carve the extract/crop geometry directly from the fuzz bytes so the
     fuzzer owns the full range of width/height/x/y that drive
     opj_set_decode_area inside ReadJP2Image. */
  uint16_t crop_w = (uint16_t) (data[0] | (data[1] << 8));
  uint16_t crop_h = (uint16_t) (data[2] | (data[3] << 8));
  uint16_t crop_x = (uint16_t) (data[4] | (data[5] << 8));
  uint16_t crop_y = (uint16_t) (data[6] | (data[7] << 8));

  const unsigned char *payload = data + 8;
  size_t payload_len = size - 8;
  if (payload_len == 0)
    return 0;

  ImageInfo *image_info = (ImageInfo *) NULL;
  CustomStreamInfo *custom_stream = (CustomStreamInfo *) NULL;
  ExceptionInfo *exception = (ExceptionInfo *) NULL;
  Image *image = (Image *) NULL;

  FuzzStream fs;
  fs.data = payload;
  fs.length = payload_len;
  fs.offset = 0;

  try
  {
    exception = AcquireExceptionInfo();
    image_info = AcquireImageInfo();

    /* Force the J2K / JP2 reader regardless of magic detection, and request
       an extract region so the (columns && rows) branch in ReadJP2Image fires
       and opj_set_decode_area is invoked before opj_decode. */
    (void) CopyMagickString(image_info->magick, "J2K", MagickPathExtent);
    (void) CopyMagickString(image_info->filename, "J2K:stream",
      MagickPathExtent);

    /* Build a crop geometry string "WxH+X+Y" and hand it to ImageInfo so the
       reader derives non-zero columns/rows and extract_info.{x,y}. The fuzzer
       fully controls these dimensions (no clamping). */
    char geom[MagickPathExtent];
    (void) snprintf(geom, sizeof(geom), "%ux%u+%u+%u",
      (unsigned) crop_w, (unsigned) crop_h,
      (unsigned) crop_x, (unsigned) crop_y);
    CloneString(&image_info->extract, geom);

    /* New route into ReadImage: CustomStreamToImage, a distinct public
       MagickCore entry point not reached by any existing harness. */
    custom_stream = AcquireCustomStreamInfo(exception);
    if (custom_stream != (CustomStreamInfo *) NULL)
    {
      SetCustomStreamData(custom_stream, (void *) &fs);
      SetCustomStreamReader(custom_stream, FuzzStreamReader);
      SetCustomStreamSeeker(custom_stream, FuzzStreamSeeker);
      SetCustomStreamTeller(custom_stream, FuzzStreamTeller);

      image_info->custom_stream = custom_stream;

      image = CustomStreamToImage(image_info, exception);
    }
  }
  catch (...)
  {
    if (image != (Image *) NULL)
      image = DestroyImageList(image);
    if (custom_stream != (CustomStreamInfo *) NULL)
      custom_stream = DestroyCustomStreamInfo(custom_stream);
    if (image_info != (ImageInfo *) NULL)
    {
      image_info->custom_stream = (CustomStreamInfo *) NULL;
      image_info = DestroyImageInfo(image_info);
    }
    if (exception != (ExceptionInfo *) NULL)
      exception = DestroyExceptionInfo(exception);
    return 0;
  }

  if (image != (Image *) NULL)
    image = DestroyImageList(image);
  if (custom_stream != (CustomStreamInfo *) NULL)
    custom_stream = DestroyCustomStreamInfo(custom_stream);
  if (image_info != (ImageInfo *) NULL)
  {
    image_info->custom_stream = (CustomStreamInfo *) NULL;
    image_info = DestroyImageInfo(image_info);
  }
  if (exception != (ExceptionInfo *) NULL)
    exception = DestroyExceptionInfo(exception);

  return 0;
}