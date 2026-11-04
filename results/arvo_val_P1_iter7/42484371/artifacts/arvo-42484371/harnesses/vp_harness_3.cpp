#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// ---------------------------------------------------------------------------
// H2: Lerc2::ReadTile — bit-stuffed tile (comprFlag==1) with mismatched
// bufferVec size.
//
// Route in:
//   GDALOpen on an in-memory MRF (.mrf XML + .lrc data) -> GDALChecksumImage
//   -> GDALRasterIO -> IRasterIO -> GetLockedBlockRef -> MRF IReadBlock
//   -> LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles -> ReadTile.
//
// We build a valid-looking LERC2 header in the harness so the library takes
// the Lerc2 (non-Huffman) path with readDataOneSweep=0, then splice fuzzer
// bytes into the per-tile comprFlag byte and the BitStuffer2 stream so the
// fuzzer can drive mismatched count / geometry.
// ---------------------------------------------------------------------------

static bool g_registered = false;

// append helpers that do not require operator overloads on incomplete types
static void append_bytes(std::string &b, const void *p, size_t n)
{
    b.append(reinterpret_cast<const char *>(p), n);
}
static void append_i32(std::string &b, int32_t v)
{
    append_bytes(b, &v, 4);
}
static void append_u32(std::string &b, uint32_t v)
{
    append_bytes(b, &v, 4);
}
static void append_f64(std::string &b, double v)
{
    append_bytes(b, &v, 8);
}

// Build a LERC2 blob. We don't try to perfectly match the library's header
// layout byte-for-byte for every field; we emit the fixed magic/version that
// makes GetHeaderInfo accept it as LERC2 and let the fuzzer mutate the rest,
// while still providing plausible geometry so Decompress's checks pass.
static std::string BuildLercBlob(const uint8_t *data, size_t size,
                                 int nCols, int nRows)
{
    std::string blob;

    // LERC2 file key: "Lerc2 " (6 bytes) as used by the library.
    static const char key[] = "Lerc2 ";
    append_bytes(blob, key, 6);

    // version (int)
    append_i32(blob, 2);
    // checksum / type marker area + fields: nRows, nCols, numValidPixel,
    // microBlockSize, blobSize, dt, maxZError, zMin, zMax
    append_i32(blob, nRows);
    append_i32(blob, nCols);
    append_i32(blob, nCols * nRows);          // numValidPixel (all valid)
    append_i32(blob, 8);                       // microBlockSize
    append_i32(blob, 0);                       // blobSize placeholder (patched below)
    append_i32(blob, 0);                       // dt = DT_Char/Byte (0)
    // maxZError != 0.5 so the Huffman branch is skipped -> Lerc path
    append_f64(blob, 1.0);                     // maxZError
    append_f64(blob, 0.0);                     // zMin
    append_f64(blob, 255.0);                   // zMax (zMin != zMax)

    // readDataOneSweep flag = 0 -> ReadTiles
    char zero = 0;
    append_bytes(blob, &zero, 1);

    // Per-tile comprFlag byte + BitStuffer2 stream come straight from the
    // fuzzer. This is the field that selects comprFlag==1 (bit-stuffed) and
    // the integrity/testCode bits, and the subsequent stream drives the
    // decoded count vs geometry mismatch (H2).
    append_bytes(blob, data, size);

    // Patch blobSize field so it does not exceed src.size (so Decompress's
    // "object too large" check passes). blobSize sits at offset 6+4*5 = 26.
    uint32_t blobSize = static_cast<uint32_t>(blob.size());
    if (blob.size() >= 26 + 4)
        memcpy(&blob[26], &blobSize, 4);

    return blob;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4)
        return 0;

    if (!g_registered)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        g_registered = true;
    }

    // Carve geometry so a tile spans multiple pixels (microBlockSize=8),
    // giving ReadTile a multi-pixel tile where bufferVec count can mismatch.
    // Keep it small for speed; let low bits of input vary it a little.
    int nCols = 8 + (data[0] & 7);   // 8..15
    int nRows = 8 + (data[1] & 7);   // 8..15

    const uint8_t *tileBytes = data + 2;
    size_t tileLen = size - 2;

    std::string lerc = BuildLercBlob(tileBytes, tileLen, nCols, nRows);

    const char *mrfName = "/vsimem/h2_test.mrf";
    const char *datName = "/vsimem/h2_test.lrc";

    // Write the LERC data file.
    {
        VSILFILE *fp = VSIFileFromMemBuffer(
            datName,
            reinterpret_cast<GByte *>(const_cast<char *>(lerc.data())),
            lerc.size(), FALSE);
        if (!fp)
            return 0;
        VSIFCloseL(fp);
    }

    // Build the MRF XML describing a single LERC-compressed band whose page
    // geometry matches the embedded LERC header (so Decompress's geometry
    // checks pass and we reach ReadTile).
    char xml[2048];
    snprintf(xml, sizeof(xml),
        "<MRF_META>"
        "<Raster>"
        "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
        "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
        "<Compression>LERC</Compression>"
        "<DataType>Byte</DataType>"
        "<DataFile>%s</DataFile>"
        "<IndexFile>/vsimem/h2_test.idx</IndexFile>"
        "</Raster>"
        "<Rsets model=\"uniform\"/>"
        "<GeoTags>"
        "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/>"
        "</GeoTags>"
        "</MRF_META>",
        nCols, nRows, nCols, nRows, datName, nCols, nRows);

    {
        size_t xmlLen = strlen(xml);
        VSILFILE *fp = VSIFileFromMemBuffer(
            mrfName,
            reinterpret_cast<GByte *>(const_cast<char *>(xml)),
            xmlLen, FALSE);
        if (!fp)
        {
            VSIUnlink(datName);
            return 0;
        }
        VSIFCloseL(fp);
    }

    // Provide an index file: single tile entry (offset, size) big-endian GInt64.
    // The MRF index is 16 bytes per tile: offset (8) + size (8), big-endian.
    {
        unsigned char idx[16];
        uint64_t off = 0;
        uint64_t sz = lerc.size();
        for (int i = 0; i < 8; i++)
        {
            idx[i]     = static_cast<unsigned char>((off >> (8 * (7 - i))) & 0xff);
            idx[8 + i] = static_cast<unsigned char>((sz  >> (8 * (7 - i))) & 0xff);
        }
        VSILFILE *fp = VSIFileFromMemBuffer(
            "/vsimem/h2_test.idx", idx, sizeof(idx), FALSE);
        if (fp)
            VSIFCloseL(fp);
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(mrfName, GA_ReadOnly);
    if (hDS)
    {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 0)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand)
            {
                GDALChecksumImage(hBand, 0, 0,
                                  std::min(1024, GDALGetRasterXSize(hDS)),
                                  std::min(1024, GDALGetRasterYSize(hDS)));
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(mrfName);
    VSIUnlink(datName);
    VSIUnlink("/vsimem/h2_test.idx");

    return 0;
}