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

// g2clib (C linkage) - Section 4 (Product Definition Section) unpacker.
// The g2int width differs between builds (int vs long), so every scalar
// in/out argument is backed by zero-initialised 64-bit storage and passed
// as an opaque pointer: correct on little-endian for either width.
extern "C" int g2_unpack4(unsigned char *cgrib, void *iofst, void *ipdsnum,
                          void *ipdstmpl, void *mappdslen, void *coordlist,
                          void *numcoord);

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

static bool g_init = false;

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

static void DoInit()
{
    if (g_init) return;
    g_init = true;
    GDALAllRegister();
}

// Route 1 (H6): truncated section 4 fed directly to g2_unpack4.
// Fuzzer owns: claimed section length, number of coordinate values
// (NV, drives gbits(...,32,0,numcoord)), PDT template number, and
// the template body bytes. The buffer is allocated to its exact size
// so any read past it is caught.
static void ProbeSection4(const uint8_t *data, size_t size)
{
    if (size < 6) return;
    uint32_t lensec = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                      ((uint32_t)data[2] << 8) | (uint32_t)data[3];
    uint16_t numcoord = (uint16_t)((data[4] << 8) | data[5]);
    uint16_t pdtnum = 0;
    size_t off = 6;
    if (size >= 8) {
        pdtnum = (uint16_t)((data[6] << 8) | data[7]);
        off = 8;
    }
    // Keep pdt numbers in the commonly-defined range most of the time,
    // but give the full 16-bit range a chance.
    if (!(data[5] & 0x80)) pdtnum = (uint16_t)(pdtnum % 64);

    size_t body = size - off;
    size_t total = 9 + body;
    unsigned char *sec = (unsigned char *)malloc(total);
    if (!sec) return;
    sec[0] = (unsigned char)(lensec >> 24);
    sec[1] = (unsigned char)(lensec >> 16);
    sec[2] = (unsigned char)(lensec >> 8);
    sec[3] = (unsigned char)(lensec);
    sec[4] = 4;  // section number
    sec[5] = (unsigned char)(numcoord >> 8);
    sec[6] = (unsigned char)(numcoord);
    sec[7] = (unsigned char)(pdtnum >> 8);
    sec[8] = (unsigned char)(pdtnum);
    if (body) memcpy(sec + 9, data + off, body);

    int64_t iofst = 0;
    int64_t ipdsnum = 0;
    int64_t mappdslen = 0;
    int64_t ncoord = 0;
    void *ipdstmpl = NULL;
    void *coordlist = NULL;
    int ret = g2_unpack4(sec, &iofst, &ipdsnum, &ipdstmpl, &mappdslen,
                         &coordlist, &ncoord);
    if (ret == 0) {
        free(ipdstmpl);
        free(coordlist);
    }
    free(sec);
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    DoInit();
    CPLPushErrorHandler(CPLQuietErrorHandler);

    // New route first: direct section-4 unpack on the raw bytes.
    ProbeSection4(buf, len);

    // Then the full GRIB driver route, restricted to the GRIB driver.
    VSILFILE* fp = VSIFileFromMemBuffer("/vsimem/test.grb2",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if (fp) VSIFCloseL(fp);
    const char* const apszDrivers[] = { "GRIB", NULL };
    GDALDatasetH hDS = GDALOpenEx("/vsimem/test.grb2", GDAL_OF_RASTER,
                                  apszDrivers, NULL, NULL);
    if (hDS) {
        char** papszMD = GDALGetMetadata(hDS, NULL);
        (void)papszMD;
        int nBands = GDALGetRasterCount(hDS);
        for (int i = 1; i <= nBands && i <= 4; i++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
            if (!hBand) continue;
            char** papszBMD = GDALGetMetadata(hBand, NULL);
            (void)papszBMD;
            (void)GDALGetDescription(hBand);
        }
        GDALClose(hDS);
    }
    VSIUnlink("/vsimem/test.grb2");
    CPLPopErrorHandler();
    return 0;
}