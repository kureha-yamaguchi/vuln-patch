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
{ v.push_back((uint8_t)(x >> 8)); v.push_back((uint8_t)x); }
static void put32(std::vector<uint8_t>& v, uint32_t x)
{
    v.push_back((uint8_t)(x >> 24)); v.push_back((uint8_t)(x >> 16));
    v.push_back((uint8_t)(x >> 8));  v.push_back((uint8_t)x);
}
static void patch32(std::vector<uint8_t>& v, size_t off, uint32_t x)
{
    v[off] = (uint8_t)(x >> 24); v[off + 1] = (uint8_t)(x >> 16);
    v[off + 2] = (uint8_t)(x >> 8); v[off + 3] = (uint8_t)x;
}

struct Params {
    uint32_t Ni, Nj;
    int drt;               // 0, 2 or 3
    const uint8_t* tmpl;   // raw template bytes for 5.2/5.3 (26 bytes carved)
    const uint8_t* payload;
    size_t payloadLen;
};

// Build one GRIB2 message.  For drt==0 a constant field (nbits=0) is emitted.
static void buildMessage(std::vector<uint8_t>& out, const Params& p)
{
    std::vector<uint8_t> m;
    // Section 0
    m.push_back('G'); m.push_back('R'); m.push_back('I'); m.push_back('B');
    put8(m, 0); put8(m, 0); put8(m, 0); put8(m, 2);
    put32(m, 0); put32(m, 0); // total length (patched later, low 32 bits)

    // Section 1 (21 bytes)
    put32(m, 21); put8(m, 1); put16(m, 7); put16(m, 0); put8(m, 2); put8(m, 1);
    put8(m, 1); put16(m, 2014); put8(m, 6); put8(m, 20); put8(m, 6);
    put8(m, 0); put8(m, 0); put8(m, 0); put8(m, 1);

    const uint32_t npts = p.Ni * p.Nj;

    // Section 3 (72 bytes, template 3.0)
    put32(m, 72); put8(m, 3); put8(m, 0); put32(m, npts); put8(m, 0); put8(m, 0);
    put16(m, 0);
    put8(m, 6); put8(m, 0); put32(m, 0); put8(m, 0); put32(m, 0); put8(m, 0);
    put32(m, 0);
    put32(m, p.Ni); put32(m, p.Nj); put32(m, 0); put32(m, 0);
    put32(m, 0); put32(m, 0);           // La1, Lo1
    put8(m, 0x30);
    put32(m, (p.Nj - 1) * 100000u);     // La2
    put32(m, (p.Ni - 1) * 100000u);     // Lo2
    put32(m, 100000u); put32(m, 100000u);
    put8(m, 0x40);

    // Section 4 (34 bytes, template 4.0)
    put32(m, 34); put8(m, 4); put16(m, 0); put16(m, 0);
    put8(m, 0); put8(m, 0); put8(m, 2); put8(m, 0); put8(m, 96);
    put16(m, 0); put8(m, 0); put8(m, 1); put32(m, 0);
    put8(m, 1); put8(m, 0); put32(m, 0);
    put8(m, 255); put8(m, 255); put32(m, 0xffffffffu);

    // Section 5
    if (p.drt == 0) {
        put32(m, 21); put8(m, 5); put32(m, npts); put16(m, 0);
        put32(m, 0x41200000u); // ref = 10.0f
        put16(m, 0); put16(m, 0); put8(m, 0); put8(m, 0);
    } else {
        const uint8_t* t = p.tmpl;
        const uint32_t len5 = (p.drt == 3) ? 49 : 47;
        put32(m, len5); put8(m, 5); put32(m, npts); put16(m, (uint32_t)p.drt);
        // reference value (raw IEEE bits)
        m.push_back(t[0]); m.push_back(t[1]); m.push_back(t[2]); m.push_back(t[3]);
        m.push_back(t[4]); m.push_back(t[5]);   // binary scale
        m.push_back(t[6]); m.push_back(t[7]);   // decimal scale
        put8(m, t[8]);                          // nbits
        put8(m, 0);                             // type of original field
        put8(m, 1);                             // group splitting method
        put8(m, t[9]);                          // missing value management
        put32(m, 0x7f7fffffu); put32(m, 0x7f7ffffeu); // primary/secondary missing
        put8(m, 0); m.push_back(t[10]); m.push_back(t[11]); m.push_back(t[12]); // NG
        put8(m, t[13]);                         // ref for group widths
        put8(m, t[14]);                         // nbits for group widths
        put16(m, 0); m.push_back(t[15]); m.push_back(t[16]); // ref group lengths
        put8(m, t[17]);                         // length increment
        put16(m, 0); m.push_back(t[18]); m.push_back(t[19]); // true last length
        put8(m, t[20]);                         // nbits scaled group lengths
        if (p.drt == 3) {
            put8(m, t[21]);                     // order of spatial differencing
            put8(m, t[22]);                     // octets of extra descriptors
        }
    }

    // Section 6: no bitmap
    put32(m, 6); put8(m, 6); put8(m, 255);

    // Section 7: (short) packed data
    put32(m, (uint32_t)(5 + p.payloadLen)); put8(m, 7);
    for (size_t i = 0; i < p.payloadLen; ++i) m.push_back(p.payload[i]);

    // Section 8
    m.push_back('7'); m.push_back('7'); m.push_back('7'); m.push_back('7');

    patch32(m, 12, (uint32_t)m.size());
    out.insert(out.end(), m.begin(), m.end());
}

static void readAllBands(GDALDatasetH hDS, int firstBand)
{
    const int nBands = GDALGetRasterCount(hDS);
    for (int i = firstBand; i <= nBands && i <= 4; ++i) {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
        if (!hBand) continue;
        int xs = GDALGetRasterBandXSize(hBand);
        int ys = GDALGetRasterBandYSize(hBand);
        if (xs <= 0 || ys <= 0 || (double)xs * ys > 4.0e6) continue;
        int bx = 0, by = 0;
        GDALGetBlockSize(hBand, &bx, &by);
        if (bx <= 0 || by <= 0 || (double)bx * by > 4.0e6) continue;
        std::vector<double> buf((size_t)bx * by + 16);
        GDALReadBlock(hBand, 0, 0, &buf[0]);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    static bool bInit = false;
    if (!bInit) {
        GDALAllRegister();
        bInit = true;
    }
    CPLPushErrorHandler(CPLQuietErrorHandler);

    static const char* const apszGRIB[] = { "GRIB", NULL };

    // ---- Route 1: synthetic two-message GRIB2 file, band 2 uses DRT 5.2/5.3
    //      and is decoded lazily via GDALReadBlock -> LoadData -> comunpack.
    const size_t kHdr = 26;
    if (len >= kHdr) {
        Params p0, p1;
        p1.Ni = (uint32_t)buf[0] + 1;
        p1.Nj = (uint32_t)buf[1] + 1;
        p1.drt = (buf[2] & 1) ? 3 : 2;
        p1.tmpl = buf + 3;
        p1.payload = buf + kHdr;
        p1.payloadLen = len - kHdr;
        if (p1.payloadLen > 1024) p1.payloadLen = 1024;

        p0 = p1;
        p0.drt = 0;
        p0.payloadLen = 0;

        std::vector<uint8_t> file;
        // If bit1 set, put the complex-packed field first so that it is
        // decoded during Open (ReadGribData from GRIBDataset::Open).
        if (buf[2] & 2) {
            buildMessage(file, p1);
            buildMessage(file, p0);
        } else {
            buildMessage(file, p0);
            buildMessage(file, p1);
        }

        const char* pszSyn = "/vsimem/grib_cmplx.grb2";
        VSILFILE* fps = VSIFileFromMemBuffer(pszSyn, &file[0], file.size(), FALSE);
        if (fps) {
            VSIFCloseL(fps);
            GDALDriverH hDrv = GDALIdentifyDriver(pszSyn, NULL);
            (void)hDrv;
            GDALDatasetH hDS = GDALOpenEx(pszSyn, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                          apszGRIB, NULL, NULL);
            if (hDS) {
                readAllBands(hDS, 1);
                GDALClose(hDS);
            }
            VSIUnlink(pszSyn);
        }
    }

    // ---- Route 2 (anchor): raw bytes as a GRIB file, as the reference harness.
    const char* pszRaw = "/vsimem/test";
    VSILFILE* fp = VSIFileFromMemBuffer(pszRaw,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if (fp) {
        VSIFCloseL(fp);
        GDALDatasetH hDS = GDALOpenEx(pszRaw, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                      apszGRIB, NULL, NULL);
        if (hDS) {
            readAllBands(hDS, 1);
            GDALClose(hDS);
        }
        VSIUnlink(pszRaw);
    }

    CPLPopErrorHandler();
    return 0;
}