#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// --- Little helpers to emit a Lerc2 header + one-sweep flag -----------------
// Layout of a Lerc2 blob (version 2 era, matching the PoC dialect):
//   "Lerc2 " (6 bytes magic, space padded)
//   int   version
//   unsigned int checksum (present for version >= 3; PoC is version 2 -> none)
//   int   nRows
//   int   nCols
//   int   numValidPixel
//   int   microBlockSize
//   int   blobSize
//   int   dt
//   double maxZError
//   double zMin
//   double zMax
//   mask section: int numBytesMask (0 => all valid)
//   Byte  readDataOneSweep flag
//   ... one-sweep payload (numValidPixel * sizeof(T)) -- deliberately short
//
// We splice fuzz bytes into nRows/nCols/dt/numValidPixel and truncate the
// payload, so ReadDataOneSweep (H1) copies past the end of the tile buffer.

static void put_i32(std::string &b, int32_t v) {
    unsigned char t[4];
    memcpy(t, &v, 4);
    b.append(reinterpret_cast<char *>(t), 4);
}
static void put_u32(std::string &b, uint32_t v) {
    unsigned char t[4];
    memcpy(t, &v, 4);
    b.append(reinterpret_cast<char *>(t), 4);
}
static void put_f64(std::string &b, double v) {
    unsigned char t[8];
    memcpy(t, &v, 8);
    b.append(reinterpret_cast<char *>(t), 8);
}

#include <string>

static void ensure_init() {
    static bool done = false;
    if (!done) {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/vsimem");
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 8)
        return 0;

    // Carve the controlling fields from the fuzz bytes. Give libFuzzer the
    // full range of nRows / nCols / numValidPixel / dt so it can violate the
    // "buffer holds numValidPixel*sizeof(T) bytes" assumption in
    // ReadDataOneSweep, without us clamping to safe values.
    //
    // We keep small-ish raster dims to keep each execution fast, but the
    // interesting over-read comes from numValidPixel vs. truncated payload
    // and from dt selecting a wide sizeof(T).
    uint32_t w = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
    uint32_t h = (uint32_t)data[2] | ((uint32_t)data[3] << 8);
    // Keep dimensions bounded so block allocation stays cheap; still let the
    // fuzzer drive them within the band.
    int nCols = (int)(w % 64) + 1;
    int nRows = (int)(h % 64) + 1;

    // dt in [0..6] -> DT_Char..DT_Double selects the template instantiation
    // (sizeof(T) 1..8). This drives the H4/H1 interaction for wide types too.
    int dtSel = data[4] % 7;

    // numValidPixel: let the fuzzer choose, including values up to nRows*nCols.
    // Must be > 0 and zMin != zMax to reach the one-sweep branch.
    uint32_t npRaw = (uint32_t)data[5] | ((uint32_t)data[6] << 8);
    int total = nRows * nCols;
    int numValidPixel = (int)(npRaw % (uint32_t)(total + 1));
    if (numValidPixel <= 0)
        numValidPixel = total; // ensure > 0 so we reach data decoding

    // The remaining fuzz bytes become the (deliberately short) one-sweep
    // payload. This is what makes ReadDataOneSweep over-read.
    const uint8_t *payload = data + 7;
    size_t payloadLen = size - 7;

    // GDAL MRF GetL2DataType maps Lerc2 dt codes; the raw-LERC open path
    // derives the MRF datatype & pagesize from this header, so nRows/nCols
    // here become the MRF pagesize automatically.
    //
    // Lerc2 DataType enum order: DT_Char(0) DT_Byte(1) DT_Short(2) DT_UShort(3)
    //   DT_Int(4) DT_UInt(5) DT_Float(6) DT_Double(7) ... We pick from a set
    //   that maps cleanly to GDAL types.
    static const int lercDt[7] = {
        1, /* DT_Byte  -> GDT_Byte   */
        2, /* DT_Short -> GDT_Int16  */
        3, /* DT_UShort-> GDT_UInt16 */
        4, /* DT_Int   -> GDT_Int32  */
        5, /* DT_UInt  -> GDT_UInt32 */
        6, /* DT_Float -> GDT_Float32*/
        7  /* DT_Double-> GDT_Float64*/
    };
    int dt = lercDt[dtSel];

    // ----- Build the Lerc2 container ---------------------------------------
    std::string blob;
    blob.append("Lerc2 ", 6);   // 6-byte magic incl. trailing space
    put_i32(blob, 2);           // version 2 (no checksum word; not Huffman-only)

    put_i32(blob, nRows);
    put_i32(blob, nCols);
    put_i32(blob, numValidPixel);
    put_i32(blob, 8);           // microBlockSize (irrelevant on one-sweep path)

    // blobSize placeholder; we patch after we know the final size. Only checked
    // to be <= src.size in Decompress, so we set it to the real size.
    size_t blobSizePos = blob.size();
    put_i32(blob, 0);

    put_i32(blob, dt);

    put_f64(blob, 1.0);         // maxZError != 0.5 so we avoid the Huffman path
    put_f64(blob, 0.0);         // zMin
    put_f64(blob, 255.0);       // zMax  (zMin != zMax so we reach data decode)

    // Mask section: numBytesMask == 0 means "all valid", no RLE stream read.
    put_i32(blob, 0);

    // readDataOneSweep flag = 1 -> take the ReadDataOneSweep branch (H1).
    blob.push_back((char)1);

    // One-sweep payload: splice the fuzz bytes here, truncated. The decoder
    // will try to read numValidPixel * sizeof(T) bytes starting from here,
    // which overruns the tile buffer (tinfo.size + 3) if the payload is short.
    blob.append(reinterpret_cast<const char *>(payload), payloadLen);

    // Patch blobSize to the actual blob length (<= file size keeps Decompress
    // from rejecting it early).
    {
        int32_t bs = (int32_t)blob.size();
        memcpy(&blob[blobSizePos], &bs, 4);
    }

    // ----- Hand the blob to GDAL via /vsimem, then drive a NEW route --------
    const char *fname = "/vsimem/h1_onesweep.lrc";
    VSIFCloseL(VSIFileFromMemBuffer(
        fname,
        reinterpret_cast<GByte *>(const_cast<char *>(blob.data())),
        blob.size(), FALSE));

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(fname, GA_ReadOnly);
    if (hDS) {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 10) nBands = 10;
        for (int i = 0; i < nBands; i++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (!hBand) continue;

            int bx = 0, by = 0;
            GDALGetBlockSize(hBand, &bx, &by);
            if (bx <= 0 || by <= 0) continue;
            // Keep work small: skip absurd block sizes.
            if ((double)bx * by > 4.0 * 1024 * 1024) continue;

            // NEW ROUTE: GDALGetRasterHistogram ->
            //   GDALRasterBand::GetHistogram -> GetLockedBlockRef ->
            //   GDALMRFRasterBand::IReadBlock -> LERC_Band::Decompress ->
            //   Lerc2::Decode -> Lerc2::ReadDataOneSweep.
            // None of the accepted harnesses call GetHistogram; the reference
            // harness uses GDALChecksumImage. This forces the same decode along
            // a different public entry point, so on the fixed build the fuzzer
            // explores histogram-driven block reads from here.
            const int nBuckets = 256;
            GUIntBig anHist[256];
            memset(anHist, 0, sizeof(anHist));
            CPLErr eErr = GDALGetRasterHistogramEx(
                hBand, -0.5, 255.5, nBuckets, anHist,
                /*bIncludeOutOfRange=*/TRUE, /*bApproxOK=*/FALSE,
                /*pfnProgress=*/nullptr, /*pProgressData=*/nullptr);
            (void)eErr;

            // A second, distinct reader route on the same parsed state:
            // GDALComputeBandStats also funnels through GetLockedBlockRef and
            // thus into the one-sweep decode path.
            double dfMean = 0.0, dfStdDev = 0.0;
            GDALComputeBandStats(hBand, /*nSampleStep=*/1,
                                 &dfMean, &dfStdDev,
                                 nullptr, nullptr);
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}