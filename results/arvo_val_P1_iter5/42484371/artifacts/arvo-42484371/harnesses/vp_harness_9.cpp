#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// In-memory file name for the raw LERC2 blob handed to GDALOpen.
#define LERC2_MEM_FILE "/vsimem/lerc2_huffman_test"

static void EnsureInit()
{
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        bInit = true;
    }
}

// Build a raw Lerc2 v2 Byte container whose header selects the Huffman branch:
//   dt == Byte, maxZError == 0.5, version >= 2, zMin != zMax, numValidPixel > 0.
// Then emit the Huffman flag byte = 1 and a (fuzzer-owned) code table / bitstream.
//
// The header layout is derived from Lerc2::GetHeaderInfo / ComputeNumBytesHeader.
// We scaffold the fixed fields and splice fuzz bytes into the fields that control
// how many bytes the Huffman decoder reads (code table sizes, bitstream, etc).
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Need at least a few bytes to carve the varying fields from.
    if (size < 8)
        return 0;

    // The Lerc2 header begins with the ASCII tag "Lerc2 " followed by an int
    // version, then a series of ints/doubles. We construct a minimal but valid
    // v2 Byte header that forces the Huffman branch, and append the fuzzed
    // payload (flag byte + Huffman code table + bitstream) after it.

    std::vector<unsigned char> blob;
    blob.reserve(size + 128);

    auto put_u8 = [&](unsigned char v) { blob.push_back(v); };
    auto put_i32 = [&](int32_t v) {
        unsigned char b[4];
        memcpy(b, &v, 4);
        blob.insert(blob.end(), b, b + 4);
    };
    auto put_f64 = [&](double v) {
        unsigned char b[8];
        memcpy(b, &v, 8);
        blob.insert(blob.end(), b, b + 8);
    };

    // --- Lerc2 header (see Lerc2::GetHeaderInfo) ---
    // Magic tag: "Lerc2 " (6 bytes)
    const char tag[6] = {'L', 'e', 'r', 'c', '2', ' '};
    blob.insert(blob.end(), tag, tag + 6);

    // version (int) = 2  -> enables the TryHuffman branch
    put_i32(2);

    // Small raster so one tile covers it and the MRF page matches.
    const int nRows = 1;
    const int nCols = 1;

    // The exact order of header fields (after the tag+version) that
    // GetHeaderInfo reads: nRows, nCols, numValidPixel, microBlockSize,
    // blobSize, dt, maxZError, zMin, zMax.
    put_i32(nRows);            // nRows
    put_i32(nCols);            // nCols
    put_i32(nRows * nCols);    // numValidPixel  (> 0, all valid)
    put_i32(8);               // microBlockSize

    // blobSize placeholder; patched after we know the final length.
    size_t blobSizePos = blob.size();
    put_i32(0);

    // dt = DT_Byte. In LercNS::Lerc2 the DataType enum orders:
    // DT_Char=0, DT_Byte=1, ... Use 1 for Byte.
    put_i32(1);               // dt = DT_Byte

    put_f64(0.5);             // maxZError == 0.5  -> lossless Huffman eligible
    put_f64(0.0);             // zMin
    put_f64(255.0);           // zMax  (zMin != zMax)

    // --- Mask section (ReadMask): numBytesMask == 0 means all-valid mask ---
    put_i32(0);               // numBytesMask = 0

    // --- Decode: readDataOneSweep flag (0 -> ReadTiles) ---
    put_u8(0);

    // --- ReadTiles Huffman branch: flag byte = 1 -> decode Huffman ---
    put_u8(1);

    // --- Fuzzer-owned payload: Huffman code table header + bitstream ---
    // This is exactly where Huffman::ReadCodeTable / Lerc2::DecodeHuffman walk
    // the cursor with no remaining-size bound. Hand the raw fuzz bytes through.
    blob.insert(blob.end(), data, data + size);

    // Patch blobSize so LERC_Band::Decompress accepts it (blobSize <= src.size).
    int32_t finalBlobSize = static_cast<int32_t>(blob.size());
    memcpy(&blob[blobSizePos], &finalBlobSize, 4);

    // Hand the blob to GDAL as an in-memory file and drive it through the MRF
    // raw-LERC open path -> IReadBlock -> LERC_Band::Decompress ->
    // Lerc2::Decode -> ReadTiles -> Huffman path.
    VSILFILE *fp = VSIFileFromMemBuffer(
        LERC2_MEM_FILE,
        reinterpret_cast<GByte *>(blob.data()),
        static_cast<vsi_l_offset>(blob.size()),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(LERC2_MEM_FILE, GA_ReadOnly);
    if (hDS != nullptr)
    {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 0)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand != nullptr)
            {
                int nXSize = std::min(1024, GDALGetRasterXSize(hDS));
                int nYSize = std::min(1024, GDALGetRasterYSize(hDS));
                if (nXSize > 0 && nYSize > 0)
                {
                    // Primary route: checksum drives RasterIO -> IReadBlock ->
                    // Decode -> ReadTiles -> Huffman path.
                    GDALChecksumImage(hBand, 0, 0, nXSize, nYSize);

                    // Diverge: exercise a different public entry point into the
                    // SAME region (GetHistogram -> GetLockedBlockRef ->
                    // IReadBlock -> Decode) so that on a fixed build this opens a
                    // new route the checksum harness does not take.
                    GUIntBig anHist[256];
                    memset(anHist, 0, sizeof(anHist));
                    GDALGetRasterHistogramEx(
                        hBand, -0.5, 255.5, 256, anHist,
                        /*bIncludeOutOfRange=*/FALSE,
                        /*bApproxOK=*/FALSE,
                        /*pfnProgress=*/nullptr,
                        /*pProgressData=*/nullptr);
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(LERC2_MEM_FILE);

    return 0;
}