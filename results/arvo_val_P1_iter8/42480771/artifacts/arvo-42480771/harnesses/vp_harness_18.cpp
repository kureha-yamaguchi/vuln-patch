#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#include "ogr_api.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "ogrsf_frmts.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

static void put_u8(std::vector<uint8_t> &v, uint32_t x) { v.push_back((uint8_t)x); }
static void put_u16(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x >> 8));
    v.push_back((uint8_t)x);
}
static void put_u32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x >> 24));
    v.push_back((uint8_t)(x >> 16));
    v.push_back((uint8_t)(x >> 8));
    v.push_back((uint8_t)x);
}
static void patch_u32(std::vector<uint8_t> &v, size_t off, uint32_t x)
{
    v[off] = (uint8_t)(x >> 24);
    v[off + 1] = (uint8_t)(x >> 16);
    v[off + 2] = (uint8_t)(x >> 8);
    v[off + 3] = (uint8_t)x;
}

static void ExerciseDataset(GDALDatasetH hDS)
{
    if (!hDS)
        return;
    char **papszMD = GDALGetMetadata(hDS, NULL);
    (void)papszMD;
    const int nBands = GDALGetRasterCount(hDS);
    for (int i = 1; i <= nBands && i <= 4; i++)
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
        if (!hBand)
            continue;
        const int nX = GDALGetRasterBandXSize(hBand);
        const int nY = GDALGetRasterBandYSize(hBand);
        int bHasNoData = FALSE;
        (void)GDALGetRasterNoDataValue(hBand, &bHasNoData);
        (void)GDALGetMetadata(hBand, NULL);
        if (nX > 0 && nY > 0 && (GIntBig)nX * nY <= 1000000)
        {
            double adfMinMax[2] = {0, 0};
            GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
        }
        else if (nX > 0 && nY > 0)
        {
            double dfVal = 0;
            GDALRasterIO(hBand, GF_Read, 0, 0, 1, 1, &dfVal, 1, 1,
                         GDT_Float64, 0, 0);
        }
    }
}

// Build a GRIB2 message with Section 6 bitmap present (indicator 0), where
// the fuzzer owns the grid point count (section 3), the bitmap byte count
// (section 6 length) and the data section.
static void RunBitmapVariant(const uint8_t *buf, size_t len)
{
    if (len < 14)
        return;
    uint32_t ni = 1 + buf[0] + ((uint32_t)(buf[1] & 0x0f) << 8);
    uint32_t nj = 1 + buf[2] + ((uint32_t)(buf[3] & 0x0f) << 8);
    uint8_t flags = buf[4];
    uint8_t nbits = buf[5];
    uint32_t npts = ni * nj;
    if (flags & 1)
        npts = ((uint32_t)buf[6] << 16) | ((uint32_t)buf[7] << 8) | buf[8];
    uint32_t ndata = npts;
    if (flags & 2)
        ndata = ((uint32_t)buf[9] << 16) | ((uint32_t)buf[10] << 8) | buf[11];
    size_t bmLen = ((size_t)buf[12] << 8) | buf[13];
    const uint8_t *rest = buf + 14;
    size_t restLen = len - 14;
    if (bmLen > restLen)
        bmLen = restLen;
    const uint8_t *bm = rest;
    const uint8_t *dat = rest + bmLen;
    size_t datLen = restLen - bmLen;
    uint8_t bmInd = (flags & 4) ? 254 : 0;
    if (flags & 8)
        bmInd = 0;

    std::vector<uint8_t> v;
    v.reserve(256 + len);
    // Section 0
    v.push_back('G'); v.push_back('R'); v.push_back('I'); v.push_back('B');
    put_u16(v, 0);
    put_u8(v, 0);   // discipline
    put_u8(v, 2);   // edition
    put_u32(v, 0);  // total length hi
    size_t totOff = v.size();
    put_u32(v, 0);  // total length lo (patched)
    // Section 1 (21 bytes)
    put_u32(v, 21); put_u8(v, 1);
    put_u16(v, 7); put_u16(v, 0); put_u8(v, 2); put_u8(v, 1); put_u8(v, 1);
    put_u16(v, 2014); put_u8(v, 6); put_u8(v, 20); put_u8(v, 6);
    put_u8(v, 0); put_u8(v, 0); put_u8(v, 0); put_u8(v, 1);
    // Section 3 (72 bytes), template 3.0
    put_u32(v, 72); put_u8(v, 3);
    put_u8(v, 0); put_u32(v, npts); put_u8(v, 0); put_u8(v, 0); put_u16(v, 0);
    put_u8(v, 6); put_u8(v, 0); put_u32(v, 0); put_u8(v, 0); put_u32(v, 0);
    put_u8(v, 0); put_u32(v, 0);
    put_u32(v, ni); put_u32(v, nj);
    put_u32(v, 0); put_u32(v, 0xffffffffU);
    put_u32(v, 0); put_u32(v, 0); put_u8(v, 0x30);
    put_u32(v, 1000000); put_u32(v, 1000000);
    put_u32(v, 1000); put_u32(v, 1000); put_u8(v, 0x40);
    // Section 4 (34 bytes), template 4.0
    put_u32(v, 34); put_u8(v, 4);
    put_u16(v, 0); put_u16(v, 0);
    put_u8(v, 0); put_u8(v, 0); put_u8(v, 2); put_u8(v, 0); put_u8(v, 0);
    put_u16(v, 0); put_u8(v, 0); put_u8(v, 1); put_u32(v, 0);
    put_u8(v, 1); put_u8(v, 0); put_u32(v, 0);
    put_u8(v, 255); put_u8(v, 255); put_u32(v, 0xffffffffU);
    // Section 5 (21 bytes), template 5.0
    put_u32(v, 21); put_u8(v, 5);
    put_u32(v, ndata); put_u16(v, 0);
    put_u32(v, 0); put_u16(v, 0); put_u16(v, 0); put_u8(v, nbits); put_u8(v, 0);
    // Section 6: bitmap present, short
    put_u32(v, (uint32_t)(6 + bmLen)); put_u8(v, 6); put_u8(v, bmInd);
    v.insert(v.end(), bm, bm + bmLen);
    // Section 7
    put_u32(v, (uint32_t)(5 + datLen)); put_u8(v, 7);
    v.insert(v.end(), dat, dat + datLen);
    // Section 8
    v.push_back('7'); v.push_back('7'); v.push_back('7'); v.push_back('7');
    patch_u32(v, totOff, (uint32_t)v.size());

    const char *pszName = "/vsimem/h5_bitmap.grb2";
    VSILFILE *fp = VSIFileFromMemBuffer(pszName, v.data(), v.size(), FALSE);
    if (!fp)
        return;
    VSIFCloseL(fp);

    GDALDriverH hDrv = GDALGetDriverByName("GRIB");
    if (hDrv)
    {
        GDALDriverH hId = GDALIdentifyDriver(pszName, NULL);
        (void)hId;
        GDALDatasetH hDS = GDALOpen(pszName, GA_ReadOnly);
        ExerciseDataset(hDS);
        if (hDS)
            GDALClose(hDS);
    }
    VSIUnlink(pszName);
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        bInit = true;
    }
    CPLPushErrorHandler(CPLQuietErrorHandler);

    // New route first: synthetic GRIB2 with present-but-short bitmap section.
    RunBitmapVariant(buf, len);

    // Anchor: raw bytes as a file, exactly like the reference harness.
    VSILFILE *fp = VSIFileFromMemBuffer("/vsimem/test",
            reinterpret_cast<GByte *>(const_cast<uint8_t *>(buf)), len, FALSE);
    if (fp)
    {
        VSIFCloseL(fp);
        const char *const apszDrivers[] = {"GRIB", NULL};
        GDALDatasetH hDS = GDALOpenEx("/vsimem/test", GDAL_OF_RASTER,
                                      apszDrivers, NULL, NULL);
        ExerciseDataset(hDS);
        if (hDS)
            GDALClose(hDS);
        VSIUnlink("/vsimem/test");
    }

    CPLPopErrorHandler();
    return 0;
}