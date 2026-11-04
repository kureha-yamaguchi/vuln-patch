#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#include "ogr_api.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "ogrsf_frmts.h"

#include "gdal.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

// H4 harness: GRIB2 message whose Section 4 (Product Definition Section) is
// fuzzer-owned: PDS template number, number of coordinate values (numcoord),
// declared section length and template payload. g2_getfld -> g2_unpack4 ->
// gbits trusts the template entry count / numcoord against the actual bytes.

#define H4_FILENAME "/vsimem/h4_sect4.grb2"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

static void put8(std::vector<uint8_t>& v, uint32_t x) { v.push_back((uint8_t)x); }
static void put16(std::vector<uint8_t>& v, uint32_t x)
{
    v.push_back((uint8_t)(x >> 8)); v.push_back((uint8_t)x);
}
static void put32(std::vector<uint8_t>& v, uint32_t x)
{
    v.push_back((uint8_t)(x >> 24)); v.push_back((uint8_t)(x >> 16));
    v.push_back((uint8_t)(x >> 8));  v.push_back((uint8_t)x);
}
static void set32(std::vector<uint8_t>& v, size_t off, uint32_t x)
{
    v[off] = (uint8_t)(x >> 24); v[off+1] = (uint8_t)(x >> 16);
    v[off+2] = (uint8_t)(x >> 8); v[off+3] = (uint8_t)x;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        bInit = true;
    }
    if (size < 10)
        return 0;

    size_t p = 0;
    const uint8_t flags = data[p++];
    const uint32_t pdtNum = ((uint32_t)data[p] << 8) | data[p+1]; p += 2;
    const uint32_t numCoord = ((uint32_t)data[p] << 8) | data[p+1]; p += 2;
    const uint32_t rawLen = ((uint32_t)data[p] << 24) | ((uint32_t)data[p+1] << 16) |
                            ((uint32_t)data[p+2] << 8) | data[p+3];
    p += 4;
    size_t n4 = data[p++];
    if (n4 > size - p) n4 = size - p;
    const uint8_t* tmpl4 = data + p;
    p += n4;
    const uint8_t* rest = data + p;
    const size_t restLen = size - p;

    std::vector<uint8_t> m;
    // Section 0
    m.push_back('G'); m.push_back('R'); m.push_back('I'); m.push_back('B');
    put16(m, 0);
    put8(m, 0);   // discipline
    put8(m, 2);   // edition
    put32(m, 0); put32(m, 0); // total length, patched later (offset 8..15)

    // Section 1 (21 bytes)
    put32(m, 21); put8(m, 1);
    put16(m, 7); put16(m, 0); put8(m, 2); put8(m, 1); put8(m, 1);
    put16(m, 2017); put8(m, 1); put8(m, 1); put8(m, 0); put8(m, 0); put8(m, 0);
    put8(m, 0); put8(m, 1);

    // Section 3 (72 bytes, template 3.0, 2x2 lat/lon)
    put32(m, 72); put8(m, 3);
    put8(m, 0); put32(m, 4); put8(m, 0); put8(m, 0); put16(m, 0);
    put8(m, 6); put8(m, 0); put32(m, 0); put8(m, 0); put32(m, 0);
    put8(m, 0); put32(m, 0);
    put32(m, 2); put32(m, 2); put32(m, 0); put32(m, 0xFFFFFFFFu);
    put32(m, 1000000); put32(m, 0); put8(m, 0x30);
    put32(m, 0); put32(m, 1000000); put32(m, 1000000); put32(m, 1000000);
    put8(m, 0);

    // Section 4: fuzzer-owned
    const size_t s4off = m.size();
    put32(m, 0); put8(m, 4);
    put16(m, numCoord);
    put16(m, pdtNum);
    m.insert(m.end(), tmpl4, tmpl4 + n4);
    const uint32_t actual4 = (uint32_t)(9 + n4);
    uint32_t decl4;
    if (flags & 0x04)
        decl4 = rawLen;                                   // whole 32-bit range
    else
        decl4 = (uint32_t)((int32_t)actual4 + (int8_t)(rawLen & 0xFF));
    set32(m, s4off, decl4);

    if (!(flags & 0x01))
    {
        // Section 5 (21 bytes, template 5.0, 8 bits)
        put32(m, 21); put8(m, 5);
        put32(m, 4); put16(m, 0);
        put32(m, 0); put16(m, 0); put16(m, 0); put8(m, 8); put8(m, 0);
        // Section 6 (no bitmap)
        put32(m, 6); put8(m, 6); put8(m, 255);
        // Section 7: 4 data bytes, consistent with ndpts*nbits
        put32(m, 9); put8(m, 7);
        for (size_t i = 0; i < 4; ++i)
            put8(m, i < restLen ? rest[i] : 0);
    }
    // Section 8
    m.push_back('7'); m.push_back('7'); m.push_back('7'); m.push_back('7');
    set32(m, 12, (uint32_t)m.size());

    VSILFILE* fp = VSIFileFromMemBuffer(H4_FILENAME, m.data(),
                                        (vsi_l_offset)m.size(), FALSE);
    if (!fp)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // New route: driver identification pass before the open.
    GDALDriverH hDrv = GDALIdentifyDriver(H4_FILENAME, nullptr);
    if (hDrv)
        (void)GDALGetDriverShortName(hDrv);

    const char* const apszAllowed[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(H4_FILENAME,
                                  GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  apszAllowed, nullptr, nullptr);
    if (hDS)
    {
        (void)GDALGetMetadata(hDS, nullptr);
        const int nBands = GDALGetRasterCount(hDS);
        for (int i = 1; i <= nBands && i <= 4; ++i)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
            if (!hBand)
                continue;
            (void)GDALGetMetadata(hBand, nullptr);
            const int xs = GDALGetRasterBandXSize(hBand);
            const int ys = GDALGetRasterBandYSize(hBand);
            if (xs > 0 && ys > 0 && (long long)xs * ys <= 1000000)
            {
                // Drives GRIBRasterBand::IReadBlock -> LoadData -> ReadGribData
                (void)GDALChecksumImage(hBand, 0, 0, xs, ys);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(H4_FILENAME);
    return 0;
}