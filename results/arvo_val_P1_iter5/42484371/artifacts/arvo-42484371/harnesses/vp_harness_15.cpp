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

// This harness targets H7: the LERC1 (CntZImage) container path in
// GDAL_MRF::LERC_Band::DecompressLERC, reached when Lerc2::GetHeaderInfo fails
// and Decompress falls back to the Lerc1 reader. That reader walks the tile
// buffer via a cursor trusting header counts, same unbounded-cursor root cause.
//
// Route: build an MRF XML + .idx + LERC1 (.lrc) data in /vsimem, GDALOpen it,
// then GDALChecksumImage -> IReadBlock -> LERC_Band::Decompress -> DecompressLERC.
//
// We also drive the PoC bytes directly as a raw-LERC blob (same byte->API
// mapping as the reference harness) so the seed still reproduces the anchor,
// while the MRF container opens the new LERC1 route.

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

// Little helper to append a 32-bit int little-endian.
static void PutI32(std::string& s, int v)
{
    unsigned char b[4];
    b[0] = (unsigned char)(v & 0xff);
    b[1] = (unsigned char)((v >> 8) & 0xff);
    b[2] = (unsigned char)((v >> 16) & 0xff);
    b[3] = (unsigned char)((v >> 24) & 0xff);
    s.append(reinterpret_cast<char*>(b), 4);
}

static void PutDouble(std::string& s, double d)
{
    s.append(reinterpret_cast<const char*>(&d), sizeof(double));
}

// Build a LERC1 "CntZImage " blob. The fuzzer owns the tile payload bytes and
// the numBytes fields, so it can declare more data than is present -> the same
// cursor-trusts-header overflow the root-cause statement describes.
static std::string BuildLerc1Blob(const uint8_t* data, size_t size,
                                  int width, int height)
{
    std::string blob;
    // magic: "CntZImage " is 10 bytes padded to a fixed-size name field.
    // The CntZImage reader expects a fixed string header.
    static const char magic[] = "CntZImage ";
    blob.append(magic, 10);

    // version, type
    PutI32(blob, 11);   // version
    PutI32(blob, 8);    // type
    // height, width
    PutI32(blob, height);
    PutI32(blob, width);
    // maxZError
    PutDouble(blob, 0.0);

    // cnt section header: numTilesVert, numTilesHori, numBytes, maxVal(float)
    // Then z section header with the same shape. Carve the numBytes and the
    // tile bytes from the fuzz input so the fuzzer controls over-read.
    int cursor = 0;
    auto grab32 = [&](int def) -> int {
        if (cursor + 4 <= (int)size)
        {
            int v = (int)data[cursor]
                  | ((int)data[cursor + 1] << 8)
                  | ((int)data[cursor + 2] << 16)
                  | ((int)data[cursor + 3] << 24);
            cursor += 4;
            return v;
        }
        return def;
    };

    int cntTilesV = grab32(1);
    int cntTilesH = grab32(1);
    int cntNumBytes = grab32(0);
    float cntMaxVal = 0.0f;

    PutI32(blob, cntTilesV);
    PutI32(blob, cntTilesH);
    PutI32(blob, cntNumBytes);
    blob.append(reinterpret_cast<char*>(&cntMaxVal), sizeof(float));

    int zTilesV = grab32(1);
    int zTilesH = grab32(1);
    int zNumBytes = grab32(0);
    float zMaxVal = 0.0f;

    PutI32(blob, zTilesV);
    PutI32(blob, zTilesH);
    PutI32(blob, zNumBytes);
    blob.append(reinterpret_cast<char*>(&zMaxVal), sizeof(float));

    // Append the remaining fuzz bytes as the tile payload. The header claims
    // cntNumBytes / zNumBytes but we only provide whatever is left -> overflow.
    if (cursor < (int)size)
        blob.append(reinterpret_cast<const char*>(data + cursor), size - cursor);

    return blob;
}

static std::string BuildMRFXML(int width, int height, const char* dataFile,
                               const char* idxFile)
{
    char buf[2048];
    snprintf(buf, sizeof(buf),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>Byte</DataType>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<DataFile>%s</DataFile>"
            "<IndexFile>%s</IndexFile>"
          "</Raster>"
          "<GeoTags>"
            "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/>"
          "</GeoTags>"
        "</MRF_META>",
        width, height, width, height, dataFile, idxFile, width, height);
    return std::string(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Small fixed block geometry so decode is cheap and tiles are few.
    const int width = 16;
    const int height = 16;

    // --- New route: LERC1 container through an MRF index+data pair. ---
    const char* mrfName = "/vsimem/h7.mrf";
    const char* idxName = "/vsimem/h7.idx";
    const char* datName = "/vsimem/h7.lrc";

    {
        std::string lrc = BuildLerc1Blob(data, size, width, height);

        // Build the .idx: one tile. Entry is offset (GIntBig BE) + size (GIntBig BE).
        // MRF idx uses big-endian 8-byte offset, 8-byte size.
        auto putBE64 = [](std::string& s, unsigned long long v) {
            for (int i = 7; i >= 0; --i)
                s.push_back((char)((v >> (i * 8)) & 0xff));
        };
        std::string idx;
        putBE64(idx, 0ULL);                          // offset
        putBE64(idx, (unsigned long long)lrc.size());// size
        // pad idx to a reasonable size (MRF may expect a full index region)
        while (idx.size() < 16)
            idx.push_back('\0');

        std::string xml = BuildMRFXML(width, height, datName, idxName);

        // Write the three vsimem files. Copy buffers (library takes ownership
        // only via the FALSE flag below => it does NOT free them).
        VSILFILE* fx = VSIFileFromMemBuffer(
            mrfName,
            reinterpret_cast<GByte*>(CPLStrdup(xml.c_str())),
            xml.size(), TRUE);
        if (fx) VSIFCloseL(fx);

        GByte* idxbuf = reinterpret_cast<GByte*>(VSIMalloc(idx.size() ? idx.size() : 1));
        if (idxbuf)
        {
            if (!idx.empty()) memcpy(idxbuf, idx.data(), idx.size());
            VSILFILE* fi = VSIFileFromMemBuffer(idxName, idxbuf, idx.size(), TRUE);
            if (fi) VSIFCloseL(fi);
        }

        GByte* datbuf = reinterpret_cast<GByte*>(VSIMalloc(lrc.size() ? lrc.size() : 1));
        if (datbuf)
        {
            if (!lrc.empty()) memcpy(datbuf, lrc.data(), lrc.size());
            VSILFILE* fd = VSIFileFromMemBuffer(datName, datbuf, lrc.size(), TRUE);
            if (fd) VSIFCloseL(fd);
        }

        GDALDatasetH hDS = GDALOpen(mrfName, GA_ReadOnly);
        if (hDS)
        {
            int nBands = GDALGetRasterCount(hDS);
            if (nBands > 0)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
                if (hBand)
                {
                    // Drive IReadBlock -> Decompress -> DecompressLERC (LERC1).
                    GDALChecksumImage(hBand, 0, 0,
                                      std::min(width, GDALGetRasterXSize(hDS)),
                                      std::min(height, GDALGetRasterYSize(hDS)));
                }
            }
            GDALClose(hDS);
        }

        VSIUnlink(mrfName);
        VSIUnlink(idxName);
        VSIUnlink(datName);
    }

    // --- Anchor route: feed PoC bytes as a raw (possibly Lerc2) blob the same
    //     way the reference harness does, so the recorded seed still reaches
    //     the known decode path. ---
    {
        const char* rawName = "/vsimem/h7_raw.bin";
        VSILFILE* fp = VSIFileFromMemBuffer(
            rawName,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            size, FALSE);
        if (fp) VSIFCloseL(fp);

        GDALDatasetH hDS = GDALOpen(rawName, GA_ReadOnly);
        if (hDS)
        {
            int nBands = std::min(10, GDALGetRasterCount(hDS));
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (hBand)
                    GDALChecksumImage(hBand, 0, 0,
                                      std::min(1024, GDALGetRasterXSize(hDS)),
                                      std::min(1024, GDALGetRasterYSize(hDS)));
            }
            GDALClose(hDS);
        }
        VSIUnlink(rawName);
    }

    CPLPopErrorHandler();
    return 0;
}