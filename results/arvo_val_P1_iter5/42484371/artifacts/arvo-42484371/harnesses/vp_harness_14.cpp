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

// One-time GDAL init
static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        inited = true;
    }
}

// Write a memory file from a byte buffer (library does not own the backing
// buffer once we pass FALSE, so we hand it a copy via VSIFWriteL).
static void WriteMemFile(const char* name, const void* buf, size_t len)
{
    VSILFILE* fp = VSIFOpenL(name, "wb");
    if (!fp) return;
    if (len)
        VSIFWriteL(buf, 1, len, fp);
    VSIFCloseL(fp);
}

// Append a little-endian int32 to a growing byte vector held as (ptr,len).
struct ByteBuf {
    unsigned char* p;
    size_t len;
    size_t cap;
    ByteBuf() : p(nullptr), len(0), cap(0) {}
    ~ByteBuf() { free(p); }
    void ensure(size_t extra) {
        if (len + extra <= cap) return;
        size_t ncap = cap ? cap * 2 : 256;
        while (ncap < len + extra) ncap *= 2;
        p = (unsigned char*)realloc(p, ncap);
        cap = ncap;
    }
    void raw(const void* d, size_t n) { ensure(n); memcpy(p + len, d, n); len += n; }
    void i32(int v) { raw(&v, 4); }
    void dbl(double v) { raw(&v, 8); }
    void byte(unsigned char b) { ensure(1); p[len++] = b; }
};

// Build an MRF XML descriptor referencing a raw LERC data/index file pair.
// pagesize X/Y must match. Band type Float32 so DecompressLERC Float32 path
// (the one the IReadBlock +3 comment explicitly reproduces) is taken.
static CPLString /*unused placeholder*/ ;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---------------------------------------------------------------------
    // ROUTE 1 (anchor): direct raw-LERC open of the fuzz bytes, exactly as the
    // reference harness turns bytes into a file + GDALOpen + GDALChecksumImage.
    // This preserves the recorded PoC's byte-to-API mapping so the seed still
    // reaches LERC_Band::Decompress / Lerc2::Decode. On a LERC1 "CntZImage "
    // blob GetHeaderInfo fails and Decompress falls into DecompressLERC.
    // ---------------------------------------------------------------------
    {
        const char* kMem = "/vsimem/raw_lerc.bin";
        VSILFILE* fp = VSIFileFromMemBuffer(
            kMem, reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size,
            FALSE);
        if (fp)
        {
            VSIFCloseL(fp);
            GDALDatasetH hDS = GDALOpen(kMem, GA_ReadOnly);
            if (hDS)
            {
                const int nBands = std::min(4, GDALGetRasterCount(hDS));
                for (int i = 0; i < nBands; i++)
                {
                    GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                    if (!hBand) continue;
                    int bx = 0, by = 0;
                    GDALGetBlockSize(hBand, &bx, &by);
                    if (by > 0 && bx <= 10 * 1024 * 1024 / by)
                    {
                        // Alternate route into GetLockedBlockRef -> IReadBlock
                        // -> Decompress: GetHistogram (not exercised by the
                        // accepted set) instead of ChecksumImage.
                        GUIntBig anHist[256];
                        memset(anHist, 0, sizeof(anHist));
                        GDALGetRasterHistogramEx(
                            hBand, -0.5, 255.5, 256, anHist,
                            /*bIncludeOutOfRange=*/TRUE,
                            /*bApproxOK=*/FALSE, NULL, NULL);
                    }
                }
                GDALClose(hDS);
            }
            VSIUnlink(kMem);
        }
    }

    // ---------------------------------------------------------------------
    // ROUTE 2 (new): build a real MRF (XML + raw index + raw data) whose data
    // file is a hand-built LERC1 "CntZImage " container with FUZZER-OWNED
    // numBytes / tile bytes.  This drives GDALMRFRasterBand::IReadBlock with a
    // tinfo.size that comes from the .idx file (not the blob length) -> exactly
    // the H8/H7 scenario where blobSize fits but the LERC1 cursor over-reads in
    // CntZImage::read / BitStuffer::read.  We reach it via GDALGetHistogram,
    // a route no accepted harness takes.
    // ---------------------------------------------------------------------
    if (size >= 16)
    {
        // Carve controlling fields from the fuzz input.
        // dims: small, bounded, but fuzzer-controlled.
        int width  = (int)(data[0] % 16) + 1;   // 1..16
        int height = (int)(data[1] % 16) + 1;   // 1..16

        // LERC1 header fields controlled by fuzzer:
        //   version, type, (then h/w/maxZError), then CntZ part + Z part each:
        //   numTilesVert, numTilesHori, numBytes, maxCntOrVal.
        int  lercVersion = (int)data[2];                 // CntZImage version
        int  lercType    = (int)data[3];                 // image type

        // numBytes fields: THE controlling values. Give the full range.
        unsigned char nb_lo = data[4];
        unsigned char nb_hi = data[5];
        int cntNumBytes = (int)((nb_hi << 8) | nb_lo);   // 0..65535

        unsigned char zb_lo = data[6];
        unsigned char zb_hi = data[7];
        int zNumBytes = (int)((zb_hi << 8) | zb_lo);     // 0..65535

        int cntTilesV = (int)data[8];
        int cntTilesH = (int)data[9];
        int zTilesV   = (int)data[10];
        int zTilesH   = (int)data[11];

        // Remaining fuzz bytes become the actual tile payload bytes that the
        // LERC1 BitStuffer/CntZImage cursor will walk.
        const uint8_t* payload = data + 12;
        size_t payloadLen = size - 12;

        // --- Build the LERC1 data blob in memory ---
        ByteBuf blob;
        // Magic: "CntZImage " (10 bytes), matches LERC1 detection.
        blob.raw("CntZImage ", 10);
        blob.i32(lercVersion);
        blob.i32(lercType);
        blob.i32(height);
        blob.i32(width);
        blob.dbl(0.001); // maxZError

        // Cnt part header: numTilesVert, numTilesHori, numBytes, maxCntInImg
        blob.i32(cntTilesV);
        blob.i32(cntTilesH);
        blob.i32(cntNumBytes);
        {
            float maxCnt = 1.0f;
            blob.raw(&maxCnt, 4);
        }
        // Cnt tile bytes: splice fuzz payload (first half).
        {
            size_t take = payloadLen / 2;
            if (take > 0)
                blob.raw(payload, take);
            payload += take;
            payloadLen -= take;
        }

        // Z part header: numTilesVert, numTilesHori, numBytes, maxZInImg
        blob.i32(zTilesV);
        blob.i32(zTilesH);
        blob.i32(zNumBytes);
        {
            float maxZ = 1.0f;
            blob.raw(&maxZ, 4);
        }
        // Z tile bytes: remainder of fuzz payload.
        if (payloadLen > 0)
            blob.raw(payload, payloadLen);

        const char* dataName = "/vsimem/mrf_data.lrc";
        const char* idxName  = "/vsimem/mrf_data.idx";
        const char* xmlName  = "/vsimem/mrf_data.mrf";

        WriteMemFile(dataName, blob.p, blob.len);

        // Build the .idx: one tile record = offset (8) + size (8), big-endian.
        // tinfo.size is read from here, independent of blob length.
        {
            unsigned char idx[16];
            // offset = 0
            memset(idx, 0, 16);
            // size = blob.len (big-endian in last 8 bytes)
            unsigned long long sz = (unsigned long long)blob.len;
            for (int b = 0; b < 8; b++)
                idx[15 - b] = (unsigned char)((sz >> (8 * b)) & 0xff);
            WriteMemFile(idxName, idx, 16);
        }

        // Build the MRF XML. Single band, Float32, LERC compression (V1),
        // pagesize == image size so one block covers the raster.
        {
            char xml[2048];
            snprintf(xml, sizeof(xml),
                "<MRF_META>"
                "<Raster>"
                "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
                "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
                "<Compression>LERC</Compression>"
                "<DataType>Float32</DataType>"
                "<DataValues NoData=\"0\"/>"
                "<DataFile>%s</DataFile>"
                "<IndexFile>%s</IndexFile>"
                "</Raster>"
                "<GeoTags><BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/></GeoTags>"
                "<Rsets model=\"uniform\"/>"
                "</MRF_META>",
                width, height, width, height,
                dataName, idxName, width, height);
            WriteMemFile(xmlName, xml, strlen(xml));
        }

        GDALDatasetH hDS = GDALOpen(xmlName, GA_ReadOnly);
        if (hDS)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand)
            {
                int bx = 0, by = 0;
                GDALGetBlockSize(hBand, &bx, &by);
                if (by > 0 && bx <= 10 * 1024 * 1024 / by)
                {
                    // NEW route into the region: GetHistogram -> GetLockedBlockRef
                    // -> IReadBlock -> LERC_Band::Decompress -> DecompressLERC
                    // (Lerc1 CntZImage::read / BitStuffer::read).
                    GUIntBig anHist[64];
                    memset(anHist, 0, sizeof(anHist));
                    GDALGetRasterHistogramEx(
                        hBand, 0.0, 256.0, 64, anHist,
                        /*bIncludeOutOfRange=*/TRUE,
                        /*bApproxOK=*/FALSE, NULL, NULL);

                    // Second entry via ChecksumImage over the same block, to
                    // also exercise the IRasterIO path on the LERC1 container.
                    GDALChecksumImage(hBand, 0, 0,
                                      std::min(1024, GDALGetRasterXSize(hDS)),
                                      std::min(1024, GDALGetRasterYSize(hDS)));
                }
            }
            GDALClose(hDS);
        }

        VSIUnlink(xmlName);
        VSIUnlink(idxName);
        VSIUnlink(dataName);
    }

    CPLPopErrorHandler();
    return 0;
}