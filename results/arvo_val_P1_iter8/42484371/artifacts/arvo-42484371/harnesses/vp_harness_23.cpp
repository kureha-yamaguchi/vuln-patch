#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// ---------------------------------------------------------------------------
// H3: Drive Lerc2::ReadTiles' Huffman branch (DecodeHuffman) via the real
// GDAL public API. We synthesize an MRF dataset that points at a LERC page we
// also synthesize. The LERC2 header is crafted so the Byte / lossless-Huffman
// path is taken (version>1, dt==Byte, maxZError==0.5, zMin!=zMax,
// readDataOneSweep=0, first ReadTiles flag byte = 1). The fuzzer owns the
// Huffman code-table / data bytes spliced after that flag, so it can violate
// the "encoded data stays within the blob" assumption at the DecodeHuffman
// site -- a different inner frame than the recorded uncompressed-tile crash.
//
// New route vs. accepted set: we exercise GDALGetDefaultHistogram (a public
// entry point not in the already-called list) which pulls blocks through
// GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode
// -> ReadTiles -> DecodeHuffman, and we build the Huffman-dialect container
// in the harness rather than discovering it from the PoC.
// ---------------------------------------------------------------------------

static void le_u32(std::string& s, uint32_t v)
{
    s.push_back((char)(v & 0xff));
    s.push_back((char)((v >> 8) & 0xff));
    s.push_back((char)((v >> 16) & 0xff));
    s.push_back((char)((v >> 24) & 0xff));
}

static void le_i32(std::string& s, int32_t v) { le_u32(s, (uint32_t)v); }

static void le_f64(std::string& s, double d)
{
    uint8_t b[8];
    memcpy(b, &d, 8);
    for (int i = 0; i < 8; i++) s.push_back((char)b[i]);
}

// Build a LERC2 blob whose header routes into the Huffman decode path.
// Layout mirrors Lerc2::ReadHeader / GetHeaderInfo field order for a Byte
// image: magic string "Lerc2 ", version int, then the integer/double fields.
static std::string BuildLercHuffmanBlob(const uint8_t* payload, size_t plen,
                                        int nCols, int nRows)
{
    std::string blob;

    // File key / magic. Lerc2 header begins with the identifier string.
    const char* key = "Lerc2 ";
    blob.append(key, strlen(key));

    // version (>1 so Huffman branch is considered)
    le_i32(blob, 2);

    // Integer header fields: checksum/type, nRows, nCols, numValidPixel,
    // microBlockSize, blobSize, numBlobsMore... (exact set varies by version;
    // we provide a plausible run of ints that keeps nCols/nRows controlling
    // tile geometry and dt==Byte).
    le_i32(blob, 0);          // dt = DT_Byte (0)
    le_i32(blob, nRows);      // nRows
    le_i32(blob, nCols);      // nCols
    le_i32(blob, nRows * nCols); // numValidPixel (all valid)
    le_i32(blob, 8);          // microBlockSize
    le_i32(blob, 0);          // blobSize placeholder (patched below)
    le_i32(blob, 0);          // extra int slot

    // Double header fields: maxZError must be 0.5 for the Huffman path,
    // and zMin != zMax so Decode does not early-return as a const image.
    le_f64(blob, 0.5);        // maxZError = 0.5  -> lossless Huffman eligible
    le_f64(blob, 0.0);        // zMin
    le_f64(blob, 255.0);      // zMax  (zMin != zMax)

    // Mask section: readMask flag / numBytesMask == 0 meaning "all valid,
    // no explicit mask stored".
    le_i32(blob, 0);          // numBytesMask = 0

    // Decode()'s one-sweep flag byte: 0 => go through ReadTiles().
    blob.push_back((char)0x00);

    // ReadTiles()'s Huffman/Lerc2 flag byte: 1 => take DecodeHuffman path.
    blob.push_back((char)0x01);

    // Everything after this is the code table + Huffman data, fully owned by
    // the fuzzer. This is the memory DecodeHuffman / Huffman::ReadCodeTable
    // walks, and where the unbounded-advance assumption can be violated.
    if (payload && plen) blob.append((const char*)payload, plen);

    // Patch the blobSize field so Decompress's coarse check (blobSize <=
    // src.size) passes and we actually enter Decode. blobSize is the 7th int
    // after the "Lerc2 " string + version: offset = 6 + 4 + (5 * 4).
    size_t blobSizeOff = strlen(key) + 4 + (5 * 4);
    uint32_t total = (uint32_t)blob.size();
    if (blobSizeOff + 4 <= blob.size())
    {
        blob[blobSizeOff + 0] = (char)(total & 0xff);
        blob[blobSizeOff + 1] = (char)((total >> 8) & 0xff);
        blob[blobSizeOff + 2] = (char)((total >> 16) & 0xff);
        blob[blobSizeOff + 3] = (char)((total >> 24) & 0xff);
    }

    return blob;
}

// Minimal MRF .mrf XML header describing a single-tile LERC Byte raster, with
// its data file and index file as sibling /vsimem objects.
static std::string BuildMrfXml(int nCols, int nRows,
                               const char* dataFile, const char* idxFile)
{
    char buf[1024];
    snprintf(buf, sizeof(buf),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>Byte</DataType>"
            "<DataValues NoData=\"0\"/>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
          "</Raster>"
          "<DataFile>%s</DataFile>"
          "<IndexFile>%s</IndexFile>"
        "</MRF_META>",
        nCols, nRows, nCols, nRows, dataFile, idxFile);
    return std::string(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    if (!initialized)
    {
        CPLSetConfigOption("CPL_TMPDIR", "/vsimem/");
        CPLSetConfigOption("GDAL_NUM_THREADS", "1");
        GDALAllRegister();
        initialized = true;
    }

    if (size < 4)
        return 0;

    // Carve tile geometry from the first bytes so the fuzzer owns the
    // numTilesVert/Hori counts and tile extents (controlling field per the
    // root-cause brief). Keep them small but non-trivial; do NOT clamp to a
    // single "safe" shape.
    int nCols = 1 + (data[0] & 0x1f);   // 1..32
    int nRows = 1 + (data[1] & 0x1f);   // 1..32
    const uint8_t* payload = data + 2;
    size_t plen = size - 2;

    const char* pszMrf  = "/vsimem/h3.mrf";
    const char* pszData = "/vsimem/h3.lrc";
    const char* pszIdx  = "/vsimem/h3.idx";

    std::string lerc = BuildLercHuffmanBlob(payload, plen, nCols, nRows);

    // The MRF index is a sequence of 16-byte records { GIntBig offset,
    // GIntBig size } in big-endian. One tile => one record pointing at our
    // LERC blob at offset 0 with its full size.
    unsigned char idx[16];
    uint64_t off = 0;
    uint64_t sz  = (uint64_t)lerc.size();
    for (int i = 0; i < 8; i++) idx[i]      = (unsigned char)((off >> (8 * (7 - i))) & 0xff);
    for (int i = 0; i < 8; i++) idx[8 + i]  = (unsigned char)((sz  >> (8 * (7 - i))) & 0xff);

    std::string xml = BuildMrfXml(nCols, nRows, pszData, pszIdx);

    // Materialize the three in-memory files. The library owns these buffers
    // only for the lifetime of the VSILFILE handles we immediately close;
    // the /vsimem objects persist until VSIUnlink.
    {
        VSILFILE* fp = VSIFileFromMemBuffer(pszMrf,
            reinterpret_cast<GByte*>(const_cast<char*>(xml.data())),
            xml.size(), FALSE);
        if (fp) VSIFCloseL(fp);
    }
    {
        VSILFILE* fp = VSIFileFromMemBuffer(pszData,
            reinterpret_cast<GByte*>(const_cast<char*>(lerc.data())),
            lerc.size(), FALSE);
        if (fp) VSIFCloseL(fp);
    }
    {
        VSILFILE* fp = VSIFileFromMemBuffer(pszIdx,
            reinterpret_cast<GByte*>(idx), sizeof(idx), FALSE);
        if (fp) VSIFCloseL(fp);
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    try
    {
        GDALDatasetH hDS = GDALOpen(pszMrf, GA_ReadOnly);
        if (hDS)
        {
            int nBands = GDALGetRasterCount(hDS);
            if (nBands > 0)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
                if (hBand)
                {
                    // NEW ROUTE: GDALGetDefaultHistogram pulls the band's
                    // blocks through GetLockedBlockRef -> IReadBlock ->
                    // LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles ->
                    // DecodeHuffman, a public entry point not used by the
                    // accepted harness set. This drives real decode work on
                    // the Huffman dialect before any anchored checksum call.
                    double dfMin = 0.0, dfMax = 0.0;
                    int nBuckets = 0;
                    GUIntBig* panHist = NULL;
                    GDALGetDefaultHistogramEx(hBand, &dfMin, &dfMax,
                                              &nBuckets, &panHist,
                                              TRUE /*bForce*/, NULL, NULL);
                    if (panHist)
                        VSIFree(panHist);

                    // Anchor: also drive the recorded outer path so the
                    // seed PoC-style geometry still reaches ReadTiles.
                    GDALChecksumImage(hBand, 0, 0,
                                      std::min(64, GDALGetRasterXSize(hDS)),
                                      std::min(64, GDALGetRasterYSize(hDS)));
                }
            }
            GDALClose(hDS);
        }
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink(pszMrf);
        VSIUnlink(pszData);
        VSIUnlink(pszIdx);
        return 0;
    }

    CPLPopErrorHandler();

    VSIUnlink(pszMrf);
    VSIUnlink(pszData);
    VSIUnlink(pszIdx);

    return 0;
}