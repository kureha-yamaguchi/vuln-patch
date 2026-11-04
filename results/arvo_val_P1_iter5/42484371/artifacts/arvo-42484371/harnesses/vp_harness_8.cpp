#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

// The MRF raw-LERC open path recognizes a blob starting with the Lerc2
// magic "Lerc2 " and derives the MRF pagesize from the Lerc2 header itself.
// We construct a Lerc2 v2 header that steers ReadTiles into the Huffman
// branch (version > 1, dt == DT_Byte, maxZError == 0.5, flag byte == 1),
// then splice the fuzzer's bytes into the code-table / bitstream fields so
// Huffman::ReadCodeTable and DecodeHuffman walk a truncated buffer.

static const char *MEM_FILENAME = "/vsimem/lerc2_huffman_test";

static void init_once()
{
    static bool done = false;
    if (!done)
    {
        done = true;
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    }
}

// Little-endian writers for building the Lerc2 header fields.
static void put_i32(std::vector<uint8_t> &v, int32_t x)
{
    for (int i = 0; i < 4; i++) v.push_back((uint8_t)((uint32_t)x >> (8 * i)));
}
static void put_f64(std::vector<uint8_t> &v, double d)
{
    uint8_t buf[8];
    memcpy(buf, &d, 8);
    for (int i = 0; i < 8; i++) v.push_back(buf[i]);
}

// Build a Lerc2 header. Layout (vulnerable Lerc2.cpp GetHeaderInfo):
//   char[6]  = "Lerc2 "
//   int      version
//   int      checksum (only present / used for version >= 3; for v2 omitted)
//   int      nRows
//   int      nCols
//   int      numValidPixel
//   int      microBlockSize
//   int      blobSize
//   int      dt
//   double   maxZError
//   double   zMin
//   double   zMax
// This mirrors the header the raw-LERC path parses. We intentionally let
// the fuzzer control the body (mask section + Huffman flag + code table).
static std::vector<uint8_t> build_lerc2_blob(const uint8_t *data, size_t size,
                                             int version)
{
    std::vector<uint8_t> blob;

    // magic
    const char *magic = "Lerc2 ";
    for (int i = 0; i < 6; i++) blob.push_back((uint8_t)magic[i]);

    put_i32(blob, version);           // version (>1 to enable Huffman branch)

    if (version >= 3)
        put_i32(blob, 0);             // checksum placeholder (v3+)

    // A small raster keeps per-input work cheap but still reaches tile decode.
    int nRows = 2;
    int nCols = 2;
    int numValid = nRows * nCols;     // all valid -> no stored RLE mask
    int microBlockSize = 8;           // one tile covers the whole image
    int blobSize = (int)size + 256;   // only checked <= file size; we over-report-ish

    put_i32(blob, nRows);
    put_i32(blob, nCols);
    put_i32(blob, numValid);
    put_i32(blob, microBlockSize);
    put_i32(blob, blobSize);
    put_i32(blob, 0);                 // dt = DT_Byte (0) -> Byte template, Huffman eligible

    put_f64(blob, 0.5);               // maxZError == 0.5 (lossless) -> Huffman branch
    put_f64(blob, 0.0);               // zMin
    put_f64(blob, 255.0);             // zMax (zMin != zMax so we reach tile/huffman path)

    // Mask section: numValidPixel == nRows*nCols => ReadMask takes the
    // "all valid" fast path and reads numBytesMask == 0 as an int.
    put_i32(blob, 0);                 // numBytesMask = 0

    // readDataOneSweep flag (read by Decode): 0 -> go to ReadTiles.
    blob.push_back(0);

    // Huffman flag byte (read at top of ReadTiles for v>1/Byte/maxZError==0.5):
    // 1 -> decode Huffman: ReadCodeTable + DecodeHuffman from the cursor.
    blob.push_back(1);

    // Everything after this is the fuzzer-owned Huffman code-table header and
    // bitstream. Splice the raw fuzz bytes here so the fuzzer explores
    // ReadCodeTable's trusted sizes and DecodeHuffman's unbounded bit reads.
    for (size_t i = 0; i < size; i++)
        blob.push_back(data[i]);

    return blob;
}

static void exercise_dataset(GDALDatasetH hDS)
{
    if (!hDS) return;

    const int nBands = std::min(4, GDALGetRasterCount(hDS));
    if (nBands <= 0) return;

    int nXSize = GDALGetRasterXSize(hDS);
    int nYSize = GDALGetRasterYSize(hDS);
    if (nXSize <= 0 || nYSize <= 0) return;

    // Guard against absurd block sizes (keep per-input work bounded).
    GDALRasterBandH hBand1 = GDALGetRasterBand(hDS, 1);
    if (!hBand1) return;
    int nBXS = 0, nBYS = 0;
    GDALGetBlockSize(hBand1, &nBXS, &nBYS);
    if (nBXS <= 0 || nBYS <= 0) return;
    if (nBYS > 0 && nBXS > 10 * 1024 * 1024 / nBYS) return;

    for (int b = 1; b <= nBands; b++)
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
        if (!hBand) continue;

        // --- NEW ROUTE 1: GDALReadBlock ---
        // Public C API that calls GDALRasterBand::ReadBlock ->
        // GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress ->
        // Lerc2::Decode -> ReadTiles -> (Huffman) ReadCodeTable/DecodeHuffman.
        // This enters the region through a different caller than
        // GDALChecksumImage, so on a fixed build the new route is explored.
        {
            int nBlocksX = (nXSize + nBXS - 1) / nBXS;
            int nBlocksY = (nYSize + nBYS - 1) / nBYS;
            size_t blockBytes =
                (size_t)nBXS * (size_t)nBYS *
                (size_t)GDALGetDataTypeSizeBytes(GDALGetRasterDataType(hBand));
            if (blockBytes > 0 && blockBytes <= 4 * 1024 * 1024)
            {
                void *pBlock = VSIMalloc(blockBytes);
                if (pBlock)
                {
                    for (int by = 0; by < nBlocksY && by < 2; by++)
                        for (int bx = 0; bx < nBlocksX && bx < 2; bx++)
                            GDALReadBlock(hBand, bx, by, pBlock);
                    VSIFree(pBlock);
                }
            }
        }

        // --- NEW ROUTE 2: GDALGetDefaultHistogramEx ---
        // This drives the same decode through GetHistogram ->
        // GetLockedBlockRef -> IReadBlock -> ... -> ReadTiles Huffman path,
        // another caller of GetLockedBlockRef not in the covered set.
        {
            double dfMin = 0.0, dfMax = 0.0;
            int nBuckets = 0;
            GUIntBig *panHist = nullptr;
            GDALGetDefaultHistogramEx(hBand, &dfMin, &dfMax, &nBuckets,
                                      &panHist, FALSE /*bForce*/,
                                      nullptr, nullptr);
            if (panHist)
                VSIFree(panHist);
        }

        // --- ANCHOR: GDALChecksumImage ---
        // The original PoC's route; reaches ReadTile/ReadTiles. Runs last so
        // the new routes above execute first on the fixed build.
        GDALChecksumImage(hBand, 0, 0,
                          std::min(1024, nXSize),
                          std::min(1024, nYSize));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size < 1)
        return 0;

    // Use one carved byte to pick Lerc2 version (2 or 3, with checksum),
    // giving the fuzzer access to both Huffman-eligible header dialects.
    int version = (data[0] & 1) ? 3 : 2;
    const uint8_t *body = data + 1;
    size_t bodyLen = size - 1;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    std::vector<uint8_t> blob = build_lerc2_blob(body, bodyLen, version);

    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(blob.data()),
        static_cast<vsi_l_offset>(blob.size()),
        FALSE /* do not take ownership */);
    if (fp)
        VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if (hDS)
    {
        exercise_dataset(hDS);
        GDALClose(hDS);
    }

    VSIUnlink(MEM_FILENAME);
    CPLPopErrorHandler();

    return 0;
}