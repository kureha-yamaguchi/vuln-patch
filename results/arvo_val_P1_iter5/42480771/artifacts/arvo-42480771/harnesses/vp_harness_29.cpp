#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#define MEM_FILENAME "/vsimem/test.grib2"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

// Build a GRIB2 PNG-packed (idrsnum 40/41) variant container around the
// fuzz bytes, exercising H2: pngunpack -> gbits unbounded read.
// Returns a newly malloc'd buffer; caller frees. Sets *outLen.
static unsigned char *build_png_variant(const uint8_t *data, size_t size,
                                        size_t *outLen)
{
    // Need enough bytes to carve control fields.
    if (size < 16) { *outLen = 0; return NULL; }

    // Carve controlling fields from the fuzz bytes (give the fuzzer the full range).
    // ndpts (number of grid points) drives gbits iteration count.
    uint32_t Nx = ((uint32_t)data[0] << 8) | data[1];
    uint32_t Ny = ((uint32_t)data[2] << 8) | data[3];
    uint32_t nbits_byte = data[4];           // per-value bit depth (idrstmpl[3])
    uint32_t ndpts = ((uint32_t)data[5] << 24) | ((uint32_t)data[6] << 16) |
                     ((uint32_t)data[7] << 8) | data[8];

    // The remaining bytes become the Section 7 "PNG" payload (deliberately short).
    const uint8_t *payload = data + 9;
    size_t payloadLen = size - 9;
    if (payloadLen > 64) payloadLen = 64; // keep message small vs. declared ndpts

    // Assemble the GRIB2 message manually.
    // We allocate generously then compute total length at the end.
    size_t cap = 256 + payloadLen;
    unsigned char *m = (unsigned char *)malloc(cap);
    if (!m) { *outLen = 0; return NULL; }
    size_t p = 0;

    // --- Section 0 (16 bytes) ---
    m[p++] = 'G'; m[p++] = 'R'; m[p++] = 'I'; m[p++] = 'B';
    m[p++] = 0; m[p++] = 0;          // reserved
    m[p++] = 0;                      // discipline
    m[p++] = 2;                      // edition 2
    // total length (8 bytes) - filled in later at offset 8..15
    size_t totLenOff = p;
    for (int i = 0; i < 8; i++) m[p++] = 0;

    // --- Section 1 (Identification), minimal length 21 ---
    {
        size_t s = p;
        m[p++]=0;m[p++]=0;m[p++]=0;m[p++]=21; // length
        m[p++]=1;                             // section number
        // 16 bytes of identification data (centre, etc.)
        for (int i = 0; i < 16; i++) m[p++] = 0;
        (void)s;
    }

    // --- Section 3 (Grid Definition) ---
    // length: 14 header + grid template. Use template 3.0 (lat/lon) size ~ 72.
    {
        uint32_t gridTmplLen = 67; // body after the 5-byte fixed + source fields
        uint32_t secLen = 14 + 1 + gridTmplLen; // approx; exact value less important
        m[p++] = (secLen >> 24) & 0xff;
        m[p++] = (secLen >> 16) & 0xff;
        m[p++] = (secLen >> 8) & 0xff;
        m[p++] = secLen & 0xff;
        m[p++] = 3;                 // section number
        m[p++] = 0;                 // source of grid definition
        // number of data points (ndpts) - 4 bytes
        m[p++] = (ndpts >> 24) & 0xff;
        m[p++] = (ndpts >> 16) & 0xff;
        m[p++] = (ndpts >> 8) & 0xff;
        m[p++] = ndpts & 0xff;
        m[p++] = 0;                 // num octets for optional list
        m[p++] = 0;                 // interpretation
        // grid definition template number (2 bytes) = 0 (lat/lon)
        m[p++] = 0; m[p++] = 0;
        // Grid template 3.0 body (fill with controllable values).
        // Place Nx and Ny where they belong so metaData->gds picks them up.
        // shape of earth etc. 15 bytes then Nx(4) Ny(4) ...
        for (int i = 0; i < 15; i++) m[p++] = 0;
        m[p++] = (Nx >> 24) & 0xff;
        m[p++] = (Nx >> 16) & 0xff;
        m[p++] = (Nx >> 8) & 0xff;
        m[p++] = Nx & 0xff;         // Ni
        m[p++] = (Ny >> 24) & 0xff;
        m[p++] = (Ny >> 16) & 0xff;
        m[p++] = (Ny >> 8) & 0xff;
        m[p++] = Ny & 0xff;         // Nj
        // remaining template bytes
        while ((p - (totLenOff)) < 0) {} // no-op
        for (int i = 0; i < 44; i++) m[p++] = 0;
    }

    // --- Section 4 (Product Definition), minimal ---
    {
        uint32_t secLen = 34;
        m[p++] = (secLen >> 24) & 0xff;
        m[p++] = (secLen >> 16) & 0xff;
        m[p++] = (secLen >> 8) & 0xff;
        m[p++] = secLen & 0xff;
        m[p++] = 4;                 // section number
        m[p++] = 0; m[p++] = 0;     // number of coordinate values
        m[p++] = 0; m[p++] = 0;     // product definition template number = 0
        for (int i = 0; i < 25; i++) m[p++] = 0; // template 4.0 body
    }

    // --- Section 5 (Data Representation): PNG template 40 ---
    {
        uint32_t secLen = 21;
        m[p++] = (secLen >> 24) & 0xff;
        m[p++] = (secLen >> 16) & 0xff;
        m[p++] = (secLen >> 8) & 0xff;
        m[p++] = secLen & 0xff;
        m[p++] = 5;                 // section number
        // number of data points
        m[p++] = (ndpts >> 24) & 0xff;
        m[p++] = (ndpts >> 16) & 0xff;
        m[p++] = (ndpts >> 8) & 0xff;
        m[p++] = ndpts & 0xff;
        // data representation template number = 40 (PNG)
        m[p++] = 0; m[p++] = 40;
        // DRS template 5.40 body:
        // reference value (4 bytes IEEE)
        m[p++] = 0; m[p++] = 0; m[p++] = 0; m[p++] = 0;
        // binary scale factor (2 bytes)
        m[p++] = 0; m[p++] = 0;
        // decimal scale factor (2 bytes)
        m[p++] = 0; m[p++] = 0;
        // number of bits (idrstmpl[3]) - 1 byte
        m[p++] = (unsigned char)(nbits_byte);
        // type of original field values - 1 byte
        m[p++] = 0;
    }

    // --- Section 6 (Bit-Map): indicator 255 = no bitmap ---
    {
        uint32_t secLen = 6;
        m[p++] = (secLen >> 24) & 0xff;
        m[p++] = (secLen >> 16) & 0xff;
        m[p++] = (secLen >> 8) & 0xff;
        m[p++] = secLen & 0xff;
        m[p++] = 6;                 // section number
        m[p++] = 255;               // no bitmap
    }

    // --- Section 7 (Data): short PNG-ish payload ---
    {
        uint32_t secLen = 5 + (uint32_t)payloadLen;
        m[p++] = (secLen >> 24) & 0xff;
        m[p++] = (secLen >> 16) & 0xff;
        m[p++] = (secLen >> 8) & 0xff;
        m[p++] = secLen & 0xff;
        m[p++] = 7;                 // section number
        for (size_t i = 0; i < payloadLen; i++) m[p++] = payload[i];
    }

    // --- Section 8 (End): "7777" ---
    m[p++] = '7'; m[p++] = '7'; m[p++] = '7'; m[p++] = '7';

    // Fill total length (8 bytes big-endian) at totLenOff.
    uint64_t total = (uint64_t)p;
    for (int i = 0; i < 8; i++)
        m[totLenOff + i] = (unsigned char)((total >> (8 * (7 - i))) & 0xff);

    *outLen = p;
    return m;
}

static void open_and_release(const char *fn)
{
    GDALDatasetH hDS = GDALOpen(fn, GA_ReadOnly);
    if (hDS)
    {
        // Touch the raster data too, exercising the band-read path (H7-adjacent)
        // but mainly keeping the simple Open probe path active.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; b++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand) continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize > 0 && nYSize > 0 && (int64_t)nXSize * nYSize < 1 << 20)
            {
                float *buf = (float *)VSIMalloc((size_t)nXSize * sizeof(float));
                if (buf)
                {
                    GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1,
                                 buf, nXSize, 1, GDT_Float32, 0, 0);
                    VSIFree(buf);
                }
            }
        }
        GDALClose(hDS);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // --- ANCHOR: feed the raw PoC bytes straight to GDALOpen, exactly the way
    //     the reference harness feeds (buf,len) to the file API (no re-encode,
    //     no prefix). This replays the recorded simple-packing crash. ---
    {
        VSILFILE *fp = VSIFileFromMemBuffer(
            MEM_FILENAME,
            reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
            size, FALSE);
        VSIFCloseL(fp);
        open_and_release(MEM_FILENAME);
        VSIUnlink(MEM_FILENAME);
    }

    // --- EXPLORE (H2): build a PNG-packed (DRS template 40) GRIB2 container
    //     around the fuzz bytes with a large declared ndpts and short Section 7,
    //     driving g2_unpack7 -> pngunpack -> gbits with unchecked counts. ---
    {
        size_t vlen = 0;
        unsigned char *variant = build_png_variant(data, size, &vlen);
        if (variant && vlen > 0)
        {
            const char *vfn = "/vsimem/test_pngvariant.grib2";
            VSILFILE *fp = VSIFileFromMemBuffer(
                vfn, reinterpret_cast<GByte *>(variant), vlen, FALSE);
            VSIFCloseL(fp);
            open_and_release(vfn);
            VSIUnlink(vfn);
        }
        free(variant);
    }

    CPLPopErrorHandler();
    return 0;
}