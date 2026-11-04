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

// H4: Lerc2::ReadHeader — drive degenerate geometry fields through the MRF/LERC
// decode path. We build an MRF container in /vsimem whose data file holds a
// minimal "Lerc2 " blob of exactly header length, with the fuzzer owning the
// geometry ints (nRows,nCols,numValidPixel,microBlockSize,blobSize,dt) and
// the doubles (maxZError,zMin,zMax). We then reach GDALMRFRasterBand::IReadBlock
// -> LERC_Band::Decompress -> Lerc2::Decode -> ReadHeader -> ReadTiles/ReadTile.
//
// New route (vs. accepted harnesses): instead of only GDALChecksumImage, this
// harness also drives GDALGetHistogram / ComputeRasterMinMax through the same
// band, exercising GetLockedBlockRef via different callers, and builds the MRF
// container itself so the fuzzer starts inside the LERC2 dialect.

static void EnsureInit()
{
    static bool inited = false;
    if( !inited )
    {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/vsimem");
        CPLPushErrorHandler(CPLQuietErrorHandler);
        inited = true;
    }
}

// LERC2 header layout (as parsed by Lerc2::ReadHeader):
//   fileKey  : "Lerc2 "  (6 bytes)
//   version  : int
//   intVec[1..6] : 6 ints  (nRows, nCols, numValidPixel, microBlockSize, blobSize, dt)
//   dblVec[0..2] : 3 doubles (maxZError, zMin, zMax)
// Total = 6 + 4 + 24 + 24 = 58 bytes (ComputeNumBytesHeader).
static const char LERC2_KEY[6] = { 'L','e','r','c','2',' ' };
static const size_t LERC2_HEADER_LEN = 6 + sizeof(int) + 6 * sizeof(int) + 3 * sizeof(double);

static int32_t rd_i32(const uint8_t* p)
{
    int32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // We want the fuzzer to own the geometry fields; carve them explicitly.
    // Need at least enough bytes to populate the header fields we control.
    // version(4) + 6 ints(24) + 3 doubles(24) = 52 controlled bytes.
    if( size < 52 )
        return 0;

    // Build the embedded LERC2 blob: fixed magic, then fuzzer-controlled fields.
    // We make the blob exactly LERC2_HEADER_LEN bytes (plus any trailing fuzz
    // payload) so ReadHeader runs against a short blob with hostile geometry.
    const uint8_t* fp = data;

    int32_t version        = rd_i32(fp +  0);
    int32_t nRows          = rd_i32(fp +  4);
    int32_t nCols          = rd_i32(fp +  8);
    int32_t numValidPixel  = rd_i32(fp + 12);
    int32_t microBlockSize = rd_i32(fp + 16);
    int32_t blobSize       = rd_i32(fp + 20);
    int32_t dt             = rd_i32(fp + 24);
    double maxZError, zMin, zMax;
    memcpy(&maxZError, fp + 28, sizeof(double));
    memcpy(&zMin,      fp + 36, sizeof(double));
    memcpy(&zMax,      fp + 44, sizeof(double));

    // The remaining fuzz bytes become the tile payload appended after the
    // header, so ReadTile/ReadTiles run against fuzzer-controlled tile data.
    const uint8_t* payload = data + 52;
    size_t payloadLen = size - 52;
    // Keep per-input work small/bounded.
    if( payloadLen > 4096 )
        payloadLen = 4096;

    // Assemble the LERC2 data blob.
    size_t lercLen = LERC2_HEADER_LEN + payloadLen;
    uint8_t* lerc = static_cast<uint8_t*>(malloc(lercLen));
    if( !lerc )
        return 0;

    size_t off = 0;
    memcpy(lerc + off, LERC2_KEY, sizeof(LERC2_KEY)); off += sizeof(LERC2_KEY);
    memcpy(lerc + off, &version, sizeof(int32_t));    off += sizeof(int32_t);
    memcpy(lerc + off, &nRows, sizeof(int32_t));          off += sizeof(int32_t);
    memcpy(lerc + off, &nCols, sizeof(int32_t));          off += sizeof(int32_t);
    memcpy(lerc + off, &numValidPixel, sizeof(int32_t));  off += sizeof(int32_t);
    memcpy(lerc + off, &microBlockSize, sizeof(int32_t)); off += sizeof(int32_t);
    memcpy(lerc + off, &blobSize, sizeof(int32_t));       off += sizeof(int32_t);
    memcpy(lerc + off, &dt, sizeof(int32_t));             off += sizeof(int32_t);
    memcpy(lerc + off, &maxZError, sizeof(double));       off += sizeof(double);
    memcpy(lerc + off, &zMin, sizeof(double));            off += sizeof(double);
    memcpy(lerc + off, &zMax, sizeof(double));            off += sizeof(double);
    if( payloadLen )
        memcpy(lerc + off, payload, payloadLen);

    // Derive an MRF page/raster geometry. For Decompress to reach Decode the
    // MRF geometry must match the embedded header geometry
    //   (img.pagesize.x == hdInfo.nCols, img.pagesize.y == hdInfo.nRows).
    // So we mirror the header geometry into the .mrf, but clamp the MRF side
    // to a small sane range to keep the container valid & allocation bounded;
    // the header still carries the raw (possibly hostile) values that ReadTile
    // trusts, and we let blobSize/dt vary freely.
    int mrfX = nCols;
    int mrfY = nRows;
    if( mrfX < 1 )  mrfX = 1;
    if( mrfX > 256 ) mrfX = 256;
    if( mrfY < 1 )  mrfY = 1;
    if( mrfY > 256 ) mrfY = 256;

    // Rewrite the header's nCols/nRows so the MRF geometry check in Decompress
    // can pass; this keeps the route into Decode/ReadHeader/ReadTiles open.
    {
        int32_t hc = mrfX, hr = mrfY;
        memcpy(lerc + 6 + 4 + 1 * 4, &hr, sizeof(int32_t)); // nRows slot
        memcpy(lerc + 6 + 4 + 2 * 4, &hc, sizeof(int32_t)); // nCols slot
    }

    // Write the LERC data file to /vsimem.
    const char* dataFile = "/vsimem/h4test.lrc";
    const char* mrfFile  = "/vsimem/h4test.mrf";

    {
        VSILFILE* df = VSIFOpenL(dataFile, "wb");
        if( df )
        {
            VSIFWriteL(lerc, 1, lercLen, df);
            VSIFCloseL(df);
        }
    }
    free(lerc);

    // Build a minimal MRF XML referencing the data file as a single LERC tile.
    // One page == whole raster, LERC compression, Byte type.
    char xml[1024];
    snprintf(xml, sizeof(xml),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>Byte</DataType>"
            "<DataFile>%s</DataFile>"
            "<IndexFile>/vsimem/h4test.idx</IndexFile>"
          "</Raster>"
        "</MRF_META>",
        mrfX, mrfY, mrfX, mrfY, dataFile);

    {
        VSILFILE* mf = VSIFOpenL(mrfFile, "wb");
        if( mf )
        {
            VSIFWriteL(xml, 1, strlen(xml), mf);
            VSIFCloseL(mf);
        }
    }

    // Build the MRF index so the single tile points at our data blob.
    // The MRF index entry is 16 bytes: big-endian offset(8) + size(8).
    {
        VSILFILE* xf = VSIFOpenL("/vsimem/h4test.idx", "wb");
        if( xf )
        {
            uint8_t idx[16];
            uint64_t tofs = 0;
            uint64_t tsz  = static_cast<uint64_t>(lercLen);
            for( int i = 0; i < 8; i++ )
                idx[i] = static_cast<uint8_t>((tofs >> (8 * (7 - i))) & 0xff);
            for( int i = 0; i < 8; i++ )
                idx[8 + i] = static_cast<uint8_t>((tsz >> (8 * (7 - i))) & 0xff);
            VSIFWriteL(idx, 1, sizeof(idx), xf);
            VSIFCloseL(xf);
        }
    }

    GDALDatasetH hDS = GDALOpen(mrfFile, GA_ReadOnly);
    if( hDS )
    {
        int nBands = GDALGetRasterCount(hDS);
        if( nBands > 0 )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if( hBand )
            {
                int xs = GDALGetRasterXSize(hDS);
                int ys = GDALGetRasterYSize(hDS);
                if( xs > 0 && ys > 0 && xs <= 256 && ys <= 256 )
                {
                    // Route 1: histogram — drives GetLockedBlockRef via
                    // GDALRasterBand::GetHistogram, a caller not used by the
                    // accepted harnesses.
                    GUIntBig panHist[16];
                    memset(panHist, 0, sizeof(panHist));
                    GDALGetRasterHistogramEx(hBand, -0.5, 255.5, 16, panHist,
                                             FALSE, TRUE, NULL, NULL);

                    // Route 2: min/max — another GetLockedBlockRef caller.
                    double adfMinMax[2] = {0, 0};
                    GDALComputeRasterMinMax(hBand, TRUE, adfMinMax);

                    // Anchor: reach the LERC2 decode path / ReadTile via the
                    // same checksum route the PoC uses.
                    GDALChecksumImage(hBand, 0, 0, xs, ys);
                }
            }
        }
        GDALClose(hDS);
    }

    VSIUnlink(mrfFile);
    VSIUnlink(dataFile);
    VSIUnlink("/vsimem/h4test.idx");

    return 0;
}